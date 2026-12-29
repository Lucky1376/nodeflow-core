package api

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
)

// handleHealth отдаёт состояние процесса и идентификатор запуска.
// Токен обязателен для всех endpoint'ов, включая healthcheck контейнера.
// Контроллер использует instance_id, чтобы обнаружить перезапуск и повторить синхронизацию.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	revisions := make(map[string]string)
	paused := []string{}
	for _, name := range configurator.ServiceNames() {
		_, path, _, _ := s.disabler(name)
		if configurator.Paused(path) {
			paused = append(paused, name)
		}
		if cfg, err := readConfig(path); err == nil {
			revisions[name] = revision(cfg)
		}
	}
	resp := map[string]any{
		"revisions":   revisions,
		"paused":      paused,
		"status":      "ok",
		"version":     s.version,
		"instance_id": s.instanceID,
		"started_at":  s.startedAt,
	}
	// Поле есть только когда есть о чём сообщить: пустой список в каждом ответе
	// приучает его не читать.
	if degraded := s.degradedServices(); len(degraded) > 0 {
		resp["degraded"] = degraded
	}
	writeJSON(w, resp)
}

// degradedServices вычисляет состояние на каждый запрос: VPN проверяется по интерфейсу,
// управляемые процессы — по намерению супервизора и фактическому признаку жизни.
func (s *Server) degradedServices() []string {
	var out []string
	for _, vpn := range configurator.VPNInterfaces {
		if s.vpnConfigured(vpn) && !s.vpnUp(vpn) {
			out = append(out, vpn.Service)
		}
	}
	alive := s.sup.AliveServices()
	for _, name := range configurator.ManagedNames() {
		// Намерение есть, процесса нет — не стартует или падает по кругу. Сервис,
		// остановленный через /services/stop, намерения не имеет и сюда не попадает.
		if s.sup.IsRunning(name) && !alive[name] {
			out = append(out, name)
		}
	}
	return out
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	info, err := metrics.GetSystemInfo()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read system metrics: %v", err)
		return
	}
	writeJSON(w, info)
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	// Отвечаем контроллеру до завершения процесса.
	writeJSON(w, map[string]string{"status": "restarting_container"})

	go func() {
		// Секунда на то, чтобы HTTP-ответ гарантированно ушёл в сеть.
		time.Sleep(1 * time.Second)

		log.Println("API requested container restart. Stopping services...")
		s.sup.StopAll()
		log.Println("Services stopped. Exiting process to trigger Docker restart policy.")

		// Tini перехватит выход, завершит контейнер, а Docker поднимет его заново.
		// ВАЖНО: контейнер обязан быть запущен с --restart=always. При on-failure
		// выход с кодом 0 не приведёт к перезапуску, и узел останется лежать.
		os.Exit(0)
	}()
}
