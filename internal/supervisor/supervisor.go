package supervisor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

type Service struct {
	Name    string
	CmdPath string
	Args    []string

	cancel context.CancelFunc

	// done закрывается, когда runLoop окончательно вышел.
	done chan struct{}

	// running — НАМЕРЕНИЕ: супервизор должен держать сервис поднятым.
	running bool

	// alive — ФАКТ: процесс прямо сейчас выполняется (для честных метрик).
	alive bool

	// proc — текущий процесс, для сигналов (SIGUSR1 hot-reload).
	proc *os.Process
}

type Supervisor struct {
	// mu защищает карту сервисов и их поля; доступ снаружи предоставляют методы Supervisor.
	mu       sync.Mutex
	services map[string]*Service

	// lifecycle сериализует Start и Stop, включая ожидание фактического завершения
	// процесса, когда running ещё отражает прежнее намерение супервизора.
	lifecycle sync.Mutex

	wg        sync.WaitGroup
	opLocksMu sync.Mutex
	opLocks   map[string]*sync.Mutex
}

func NewSupervisor() *Supervisor {
	return &Supervisor{
		services: make(map[string]*Service),
		opLocks:  make(map[string]*sync.Mutex),
	}
}

func (s *Supervisor) Start(name, cmdPath string, args []string) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	s.mu.Lock()
	if svc, exists := s.services[name]; exists && svc.running {
		s.mu.Unlock()
		return fmt.Errorf("service %s is already running", name)
	}

	ctx, cancel := context.WithCancel(context.Background())
	svc := &Service{
		Name:    name,
		CmdPath: cmdPath,
		Args:    args,
		cancel:  cancel,
		done:    make(chan struct{}),
		running: true,
	}
	s.services[name] = svc
	s.mu.Unlock()

	s.wg.Go(func() { // Go 1.25
		s.runLoop(ctx, svc)
	})

	return nil
}

func (s *Supervisor) Stop(name string) error {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	s.mu.Lock()
	svc, exists := s.services[name]
	if !exists || !svc.running {
		s.mu.Unlock()
		return fmt.Errorf("service %s is not running", name)
	}
	svc.cancel()
	s.mu.Unlock() // отпускаем ДО ожидания, иначе runLoop не сможет обновить своё состояние

	<-svc.done // ждём, пока ОС реально убьёт процесс и освободит порты

	s.mu.Lock()
	svc.running = false
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) StopAll() {
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()

	s.mu.Lock()
	for name, svc := range s.services {
		if svc.running {
			log.Printf("[Supervisor] Stopping %s...", name)
			svc.cancel()
			svc.running = false
			// Поштучно здесь не блокируемся — ниже есть s.wg.Wait()
		}
	}
	s.mu.Unlock()

	s.wg.Wait() // ждём фактического завершения всех горутин
}

// IsRunning отвечает на вопрос «супервизор держит этот сервис поднятым».
//
// Это НАМЕРЕНИЕ, а не факт наличия процесса в данную миллисекунду: между падением и
// перезапуском по backoff намерение остаётся прежним. Факт — у AliveServices.
func (s *Supervisor) IsRunning(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	svc, exists := s.services[name]
	return exists && svc.running
}

// Reload просит запущенный сервис перечитать конфиг через SIGUSR1.
//
// Для 3proxy это горячая перезагрузка. Директива noforce в нашем шаблоне СОЗНАТЕЛЬНО НЕ
// используется (см. configurator.socks5TmplStr), то есть действует дефолтный force:
// reload переаутентифицирует активные сессии, но сессии посторонних юзеров при этом не
// рвутся (их креды не изменились), а сессия отозванного обрывается сразу. Это и нужно —
// отзыв доступа применяется немедленно.
//
// Процесс копируем под локом, а сигналим уже без лока, чтобы не держать mu на syscall.
func (s *Supervisor) Reload(name string) error {
	s.mu.Lock()
	svc, exists := s.services[name]
	if !exists || !svc.running || svc.proc == nil {
		s.mu.Unlock()
		return fmt.Errorf("service %s is not running", name)
	}
	proc := svc.proc
	s.mu.Unlock()

	// Платформозависимая отправка сигнала: SIGUSR1 определён только на UNIX,
	// поэтому реализация вынесена в reload_unix.go / reload_windows.go (build tags).
	return reloadService(proc, name)
}

// AliveServices возвращает снимок реально работающих сервисов.
// Лок берётся коротко и сразу отпускается: вызывающий код собирает тяжёлые
// метрики (чтение /proc, HTTP к telemt) уже БЕЗ удержания mu — иначе медленный
// сбор стопорит Start/Stop/sync.
func (s *Supervisor) AliveServices() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := make(map[string]bool, len(s.services))
	for name, svc := range s.services {
		if svc.alive {
			res[name] = true
		}
	}
	return res
}

// LockService возвращает per-service мьютекс операций (sync/reload/restart).
// Сериализует составные операции (записать конфиг + применить) относительно друг друга.
func (s *Supervisor) LockService(name string) *sync.Mutex {
	s.opLocksMu.Lock()
	defer s.opLocksMu.Unlock()
	m, ok := s.opLocks[name]
	if !ok {
		m = &sync.Mutex{}
		s.opLocks[name] = m
	}
	return m
}

func (s *Supervisor) setProcessState(svc *Service, proc *os.Process, alive bool) {
	s.mu.Lock()
	svc.proc = proc
	svc.alive = alive
	s.mu.Unlock()
}

// prefixWriter дописывает [имя-сервиса] перед каждой строкой лога процесса.
// Отдельный инстанс на stdout и на stderr -> общего состояния нет, гонки нет.
type prefixWriter struct {
	prefix string
	dst    io.Writer
	buf    []byte
}

func (w *prefixWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		fmt.Fprintf(w.dst, "%s %s\n", w.prefix, w.buf[:i])
		w.buf = w.buf[i+1:]
	}
	return len(p), nil
}

// Flush выводит последнюю неполную строку процесса при его завершении.
func (w *prefixWriter) Flush() {
	if len(w.buf) == 0 {
		return
	}
	fmt.Fprintf(w.dst, "%s %s\n", w.prefix, w.buf)
	w.buf = nil
}

const (
	minBackoff = 3 * time.Second
	maxBackoff = 60 * time.Second
	healthyRun = 30 * time.Second // прожил дольше — считаем здоровым, сбрасываем эскалацию backoff
)

func (s *Supervisor) runLoop(ctx context.Context, svc *Service) {
	// Гарантируем, что канал закроется при выходе (разблокирует Stop)
	defer close(svc.done)

	prefix := "[" + svc.Name + "]"
	backoff := minBackoff

	for {
		cmd := exec.CommandContext(ctx, svc.CmdPath, svc.Args...)
		// Без этих двух строк CommandContext на отмене шлёт SIGKILL, и telemt/3proxy
		// не успевают закрыть соединения. Даём 5 секунд на штатное завершение,
		// после чего Go сам добьёт процесс.
		cmd.Cancel = func() error { return termProcess(cmd.Process) }
		cmd.WaitDelay = 5 * time.Second
		stdout := &prefixWriter{prefix: prefix, dst: os.Stdout}
		stderr := &prefixWriter{prefix: prefix, dst: os.Stderr}
		cmd.Stdout = stdout
		cmd.Stderr = stderr

		log.Printf("[Supervisor] Starting %s...", svc.Name)
		started := time.Now()

		if err := cmd.Start(); err != nil {
			s.setProcessState(svc, nil, false)
			if ctx.Err() != nil {
				log.Printf("[Supervisor] %s stopped intentionally.", svc.Name)
				return
			}
			log.Printf("[Supervisor] %s failed to start: %v. Retrying in %s...", svc.Name, err, backoff)
			if !sleepOrDone(ctx, backoff) {
				return
			}
			backoff = nextBackoff(backoff)
			continue
		}

		// Процесс реально запущен -> фиксируем PID и живость (для метрик/Reload)
		s.setProcessState(svc, cmd.Process, true)

		err := cmd.Wait()

		// Wait дожидается копирующих горутин exec (и при WaitDelay — тоже, закрыв трубы),
		// так что писать в буферы больше некому и Flush гонки не создаёт.
		stdout.Flush()
		stderr.Flush()

		// Процесс завершился -> живости больше нет, PID невалиден
		s.setProcessState(svc, nil, false)

		if ctx.Err() != nil {
			log.Printf("[Supervisor] %s stopped intentionally.", svc.Name)
			return // Выходим из цикла, канал done закрывается
		}

		if time.Since(started) >= healthyRun {
			backoff = minBackoff // сервис работал стабильно — сбрасываем эскалацию
		}

		log.Printf("[Supervisor] %s crashed: %v. Restarting in %s...", svc.Name, err, backoff)
		if !sleepOrDone(ctx, backoff) {
			return
		}
		if time.Since(started) < healthyRun {
			backoff = nextBackoff(backoff) // быстрый краш — эскалируем, чтобы не молотить вечно
		}
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func nextBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > maxBackoff {
		return maxBackoff
	}
	return next
}
