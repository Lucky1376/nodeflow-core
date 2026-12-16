//go:build !windows

package supervisor

import (
	"sync"
	"testing"
	"time"
)

// Тесты жизненного цикла процессов выполняются с реальными дочерними процессами Unix.

const svc = "probe"

// sleeper — долгоживущий процесс, который не завершится сам за время теста.
func sleeper() (string, []string) { return "sleep", []string{"30"} }

func mustStart(t *testing.T, s *Supervisor) {
	t.Helper()
	cmd, args := sleeper()
	if err := s.Start(svc, cmd, args); err != nil {
		t.Fatalf("Start: %v", err)
	}
}

// waitAlive ждёт, пока процесс реально запустится (Start только ставит намерение
// и отпускает горутину).
func waitAlive(t *testing.T, s *Supervisor, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.AliveServices()[svc] == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("процесс не пришёл в состояние alive=%v за 5 секунд", want)
}

func TestStartStopLifecycle(t *testing.T) {
	s := NewSupervisor()
	t.Cleanup(s.StopAll)

	mustStart(t, s)
	if !s.IsRunning(svc) {
		t.Fatal("после Start намерение должно быть «поднят»")
	}
	waitAlive(t, s, true)

	if err := s.Stop(svc); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if s.IsRunning(svc) {
		t.Error("после Stop намерение должно быть «погашен»")
	}
	if s.AliveServices()[svc] {
		// Иначе порт ещё занят, и следующий Start упадёт на bind.
		t.Error("Stop обязан вернуться только после фактической смерти процесса")
	}
}

func TestStartTwiceIsRejected(t *testing.T) {
	s := NewSupervisor()
	t.Cleanup(s.StopAll)

	mustStart(t, s)
	cmd, args := sleeper()
	if err := s.Start(svc, cmd, args); err == nil {
		t.Fatal("второй Start должен быть отвергнут, иначе получим два процесса на одном порту")
	}
}

func TestStopUnknownServiceIsRejected(t *testing.T) {
	s := NewSupervisor()
	if err := s.Stop("nope"); err == nil {
		t.Fatal("Stop несуществующего сервиса должен возвращать ошибку")
	}
}

// TestStopThenStartLeavesServiceUp запускает Stop и Start параллельно под race detector.
// Условие проверяет согласованность успешного Start с фактическим состоянием сервиса.
func TestStopThenStartLeavesServiceUp(t *testing.T) {
	for i := range 10 {
		s := NewSupervisor()
		mustStart(t, s)
		waitAlive(t, s, true)

		var (
			wg       sync.WaitGroup
			startErr error
		)
		wg.Add(2)
		go func() { defer wg.Done(); _ = s.Stop(svc) }()
		go func() {
			defer wg.Done()
			cmd, args := sleeper()
			startErr = s.Start(svc, cmd, args)
		}()
		wg.Wait()

		if startErr == nil && !s.IsRunning(svc) {
			t.Fatalf("итерация %d: Start вернул nil, но сервис не поднят", i)
		}
		s.StopAll()
	}
}

// slowStopper — процесс, который на SIGTERM завершается только через ~1 с. Супервизор
// гасит сервис SIGTERM'ом и ждёт выхода (до WaitDelay), так что всё это время Stop уже
// отменил сервис, но ещё не снял намерение running: окно гонки становится шириной в
// секунду, а не в микросекунды.
func slowStopper() (string, []string) {
	return "sh", []string{"-c", "trap 'sleep 1; exit 0' TERM; while :; do sleep 0.05; done"}
}

// TestStartDuringStopWaitsForIt — Start, пришедший, пока Stop ждёт выхода процесса,
// обязан дождаться конца Stop и поднять сервис, а не ответить «already running».
//
// Медленное завершение процесса расширяет окно между отменой контекста и снятием running.
func TestStartDuringStopWaitsForIt(t *testing.T) {
	s := NewSupervisor()
	t.Cleanup(s.StopAll)

	cmd, args := slowStopper()
	if err := s.Start(svc, cmd, args); err != nil {
		t.Fatalf("start: %v", err)
	}
	waitAlive(t, s, true)

	stopped := make(chan error, 1)
	go func() { stopped <- s.Stop(svc) }()

	// Stop уже отправил SIGTERM и ждёт: процесс выйдет только через ~1 с.
	time.Sleep(200 * time.Millisecond)

	cmd, args = sleeper()
	if err := s.Start(svc, cmd, args); err != nil {
		t.Fatalf("Start во время Stop отказал (%v): после Stop сервис остался бы лежать", err)
	}
	if err := <-stopped; err != nil {
		t.Fatalf("stop: %v", err)
	}
	if !s.IsRunning(svc) {
		t.Fatal("после Stop→Start сервис не поднят")
	}
	waitAlive(t, s, true)
}

func TestLockServiceReturnsSameMutexPerName(t *testing.T) {
	s := NewSupervisor()
	// Через переменные, а не `s.LockService("a") != s.LockService("a")`: два вызова
	// здесь осмысленно разные, но staticcheck (SA4000) видит в такой записи сравнение
	// выражения с самим собой.
	first, second := s.LockService("a"), s.LockService("a")
	if first != second {
		t.Error("один и тот же сервис должен получать один мьютекс, иначе сериализации нет")
	}
	if s.LockService("a") == s.LockService("b") {
		t.Error("разные сервисы не должны блокировать друг друга")
	}
}

// TestLockServiceIsConcurrencySafe — ленивое создание мьютексов идёт из параллельных
// HTTP-хендлеров; без opLocksMu это гонка на карте, которую видно только под -race.
func TestLockServiceIsConcurrencySafe(t *testing.T) {
	s := NewSupervisor()
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.LockService("shared")
		}()
	}
	wg.Wait()
}

func TestIsRunningIsIntentNotLiveness(t *testing.T) {
	s := NewSupervisor()
	t.Cleanup(s.StopAll)

	// Процесс, который падает сразу: намерение держать его поднятым остаётся, а
	// фактической жизни между попытками нет. Эти два вопроса обязаны отвечаться разными
	// методами — на их смешении /metrics показывал бы «running» у сервиса, который
	// в цикле падает и перезапускается.
	if err := s.Start(svc, "false", nil); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Краш происходит за миллисекунды, после него runLoop уходит в backoff на 3 секунды.
	// Полсекунды гарантированно попадают в это окно.
	time.Sleep(500 * time.Millisecond)

	if s.AliveServices()[svc] {
		t.Error("процесс упал — AliveServices не должен его показывать")
	}
	if !s.IsRunning(svc) {
		t.Error("IsRunning — это намерение супервизора, оно переживает краш процесса")
	}
}
