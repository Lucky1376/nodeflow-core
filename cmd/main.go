package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Lucky1376/nodeflow-core/internal/api"
	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/crypto"
	"github.com/Lucky1376/nodeflow-core/internal/firewall"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
	"github.com/Lucky1376/nodeflow-core/internal/supervisor"
)

// apiPort — порт API агента внутри контейнера (install-node.sh публикует -p ВНЕШНИЙ:9090).
// Фаервол держит его открытым со стороны WAN всегда, в отличие от портов сервисов.
const apiPort = 9090

func main() {
	log.Println("Initializing Nodeflow Core...")

	// 1. Получаем токен безопасности
	agentToken := os.Getenv("AGENT_TOKEN")
	if agentToken == "" {
		log.Fatal("CRITICAL: AGENT_TOKEN environment variable is not set. Refusing to start.")
	}

	// Контроллер сравнивает идентификатор между опросами и после его смены
	// повторно передаёт конфигурацию сервисов.
	instanceID := newInstanceID()
	startedAt := time.Now().Unix()
	log.Printf("Agent instance_id=%s started_at=%d", instanceID, startedAt)

	// 2. Инициализация супервизора, фаервола и трекеров
	sup := supervisor.NewSupervisor()
	if err := firewall.Init(apiPort); err != nil {
		log.Fatalf("CRITICAL: firewall init failed (no isolation/NAT) — refusing to start: %v", err)
	}
	metrics.InitSocksLogTailer()
	startSocksLogRotator(sup)

	// Восстанавливаем сервисы по конфигурациям в writable-слое контейнера:
	// сетевые интерфейсы и дочерние процессы после перезапуска нужно создать заново.
	restoreServices(sup)

	// 4. Подготовка защищенного HTTPS сервера
	tlsConfig, err := crypto.GenerateOrLoadTLSConfig()
	if err != nil {
		log.Fatalf("Failed to generate or load TLS config: %v", err)
	}

	srv := api.NewServer(sup, agentToken, instanceID, startedAt)

	// Снаружи открываются порты только тех сервисов, у которых есть конфиг: выключенный
	// (/services/disable) или ни разу не синкнутый сервис отвечает тишиной. Без этого шага
	// после Init открыт один API, поэтому провал — отказ стартовать, а не узел, который
	// по /health здоров, а клиентов не пускает.
	if err := srv.RefreshServicePorts(); err != nil {
		log.Fatalf("CRITICAL: cannot open service ports in firewall — refusing to start: %v", err)
	}

	server := &http.Server{
		Addr:      fmt.Sprintf("0.0.0.0:%d", apiPort),
		Handler:   srv.Routes(),
		TLSConfig: tlsConfig,

		// Таймауты, а не дефолт. У net/http дефолт — их отсутствие, то есть соединение
		// живёт бесконечно; порт 9090 публикуется на 0.0.0.0, а узел это VPS на 1 ГБ.
		// Пара сотен медленных соединений исчерпывали бы дескрипторы без единого
		// валидного запроса, и никакая авторизация от этого не защищает: она проверяется
		// уже ПОСЛЕ чтения заголовков.
		//
		// WriteTimeout с запасом перекрывает самый долгий хендлер — /diagnose с двумя
		// попытками TLS-пробы (~15 с в худшем случае).
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Ошибка HTTPS-сервера проходит через общий shutdown, чтобы остановить дочерние процессы.
	srvErr := make(chan error, 1)
	go func() {
		log.Printf("Agent API listening on https://0.0.0.0:%d", apiPort)
		if err := server.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			srvErr <- err
		}
	}()

	// 6. Ожидание сигналов для Graceful Shutdown
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)
	select {
	case <-stopChan:
	case err := <-srvErr:
		log.Printf("CRITICAL: HTTPS server crashed: %v", err)
	}

	log.Println("Shutdown signal received. Shutting down gracefully...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Printf("HTTP server shutdown error: %v", err)
	}

	sup.StopAll()
	log.Println("Agent completely stopped.")
}

// newInstanceID — случайный идентификатор запуска агента (host uptime ловит
// только ребут VPS, но НЕ рестарт одного контейнера; instance_id ловит оба).
func newInstanceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("ts-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// restoreServices поднимает сервисы с непустыми конфигурациями. Ошибки восстановления
// отражаются в /health через degraded; последующий sync может повторить применение.
func restoreServices(sup *supervisor.Supervisor) {
	log.Println("Restoring services from persisted configs (post-restart recovery)...")

	for _, vpn := range configurator.VPNInterfaces {
		if !configurator.ConfigPresent(vpn.ConfigPath()) {
			continue
		}
		log.Printf("--> Restoring %s...", vpn.Interface)
		if out, err := exec.Command(vpn.QuickTool(), "up", vpn.Interface).CombinedOutput(); err != nil {
			log.Printf("--> [Warning] failed to restore %s: %v (%s)", vpn.Interface, err, strings.TrimSpace(string(out)))
		}
	}

	for _, spec := range []configurator.ProcessSpec{configurator.Socks5Process, configurator.MTProxyProcess} {
		if !configurator.ConfigPresent(spec.ConfigPath) {
			continue
		}
		log.Printf("--> Restoring %s...", spec.Name)
		if err := sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
			log.Printf("--> [Warning] failed to restore %s: %v", spec.Name, err)
		}
	}
}

// startSocksLogRotator ограничивает размер лога 3proxy в writable-слое контейнера.
// После rename сервис получает SIGUSR1 и открывает новый файл, а тейлер дочитывает старый.
// rename+reload выполняются под per-service opLock 'socks5', общим с /api/v1/socks5/sync,
// чтобы два reload не пересекались с сменой inode лог-файла.
func startSocksLogRotator(sup *supervisor.Supervisor) {
	const (
		path     = "/var/log/3proxy.log"
		rotated  = "/var/log/3proxy.log.old"
		maxBytes = 50 * 1024 * 1024 // 50 MB
	)
	go func() {
		for {
			time.Sleep(60 * time.Second)
			info, err := os.Stat(path)
			if err != nil || info.Size() < maxBytes {
				continue
			}
			log.Printf("[LogRotator] 3proxy log exceeded %d bytes, rotating...", int64(maxBytes))

			// Берём тот же opLock, что и socks5/sync — атомарность rename+reload
			// относительно идущего sync. Лок ленивый, живёт в супервизоре.
			lock := sup.LockService(configurator.Socks5Process.Name)
			lock.Lock()

			_ = os.Remove(rotated)
			if err := os.Rename(path, rotated); err != nil {
				log.Printf("[LogRotator] rename failed: %v", err)
				lock.Unlock()
				continue
			}
			// Тейлер дочитывает строки, записанные между последним проходом и rename.
			metrics.NotifySocksLogRotated(rotated)

			// 3proxy переоткроет лог-файл при reload (до этого ещё пишет в .old).
			// Reload переаутентифицирует активные сессии (дефолтный force), но креды при
			// ротации лога не меняются, поэтому ни одна сессия не рвётся.
			if err := sup.Reload(configurator.Socks5Process.Name); err != nil {
				log.Printf("[LogRotator] reload after rotate failed: %v", err)
			}

			lock.Unlock()
		}
	}()
}
