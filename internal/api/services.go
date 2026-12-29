package api

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
	"github.com/Lucky1376/nodeflow-core/internal/netutils"
)

// Start, Stop и sync сериализуются одним per-service локом: Stop ожидает завершение
// процесса, и параллельный Start не должен наблюдать промежуточное состояние.
func (s *Server) handleServiceStart(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	spec, ok := configurator.ManagedProcesses[name]
	if !ok {
		writeJSONError(w, http.StatusBadRequest,
			"unknown or unsupported service %q (supported: %s)", name, strings.Join(configurator.ManagedNames(), ", "))
		return
	}

	lock := s.sup.LockService(name)
	lock.Lock()
	defer lock.Unlock()

	if configurator.Paused(spec.ConfigPath) {
		writeJSONError(w, http.StatusConflict, "service is paused, use resume")
		return
	}
	if err := s.sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
		writeJSONError(w, http.StatusConflict, "%v", err)
		return
	}
	writeJSON(w, map[string]string{"status": "started", "service": name})
}

// handleServiceDisable останавливает сервис и очищает его конфигурацию. После перезапуска
// контейнера сервис остаётся выключенным, а следующий sync включает его с новой конфигурацией.
// В отличие от stop, disable поддерживает VPN и идемпотентен.
func (s *Server) handleServiceDisable(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	lockKey, path, disable, ok := s.disabler(name)
	if !ok {
		writeJSONError(w, http.StatusBadRequest,
			"unknown service %q (supported: %s)", name, strings.Join(configurator.ServiceNames(), ", "))
		return
	}

	// Тот же лок, что у */sync этого сервиса: синк не должен записать конфиг между
	// остановкой и обнулением.
	lock := s.sup.LockService(lockKey)
	lock.Lock()
	defer lock.Unlock()
	if _, ok := checkRevision(w, r, path, nil); !ok {
		return
	}
	err := disable()
	if err == nil {
		err = clearPause(path)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to disable %s: %v", name, err)
		return
	}

	if err := s.RefreshServicePorts(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "%s disabled, but firewall ports not updated: %v", name, err)
		return
	}
	w.Header().Set("ETag", "\"empty\"")
	writeJSON(w, map[string]string{"status": "disabled", "service": name})
}

// disabler возвращает ключ лока и действие выключения для имени сервиса.
func (s *Server) disabler(name string) (lockKey, path string, disable func() error, ok bool) {
	if vpn, ok := configurator.VPNByService(name); ok {
		return vpn.Interface, vpn.ConfigPath(), func() error { return disableVPN(vpn) }, true
	}
	if spec, ok := configurator.ManagedProcesses[name]; ok {
		return spec.Name, spec.ConfigPath, func() error { return s.disableProcess(spec) }, true
	}
	return "", "", nil, false
}

// disableVPN опускает интерфейс и обнуляет его конфиг.
func disableVPN(vpn configurator.VPNInterface) error {
	if err := stopVPN(vpn); err != nil {
		return err
	}
	return writeConfigAtomic(vpn.ConfigPath(), nil)
}

func stopVPN(vpn configurator.VPNInterface) error {
	if netutils.InterfaceExists(vpn.Interface) {
		out, err := exec.Command(vpn.QuickTool(), "down", vpn.Interface).CombinedOutput()
		if err != nil {
			// wg-quick down разбирает конфиг; если тот повреждён, интерфейс снимается
			// напрямую — иначе выключить именно сломанный сервис было бы нельзя.
			out2, err2 := exec.Command("ip", "link", "delete", "dev", vpn.Interface).CombinedOutput()
			if err2 != nil {
				return fmt.Errorf("%s down: %v (%s); ip link delete: %v (%s)", vpn.QuickTool(),
					err, strings.TrimSpace(string(out)), err2, strings.TrimSpace(string(out2)))
			}
		}
	}
	return nil
}

func clearPause(path string) error {
	err := os.Remove(path + ".paused")
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Server) setPaused(pause bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		lockKey, path, _, ok := s.disabler(name)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "unknown service")
			return
		}
		lock := s.sup.LockService(lockKey)
		lock.Lock()
		defer lock.Unlock()
		cfg, err := readConfig(path)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "cannot read current config")
			return
		}
		tag := "\"" + revision(cfg) + "\""
		if tags := r.Header.Values("If-Match"); len(tags) != 1 || tags[0] != tag {
			writeJSONError(w, http.StatusPreconditionFailed, "service configuration changed")
			return
		}
		err = s.changePause(name, path, pause, len(cfg) != 0)
		portsErr := s.RefreshServicePorts()
		if err != nil || portsErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to change service state")
			return
		}
		w.Header().Set("ETag", tag)
		writeJSON(w, map[string]any{"service": name, "paused": pause})
	}
}

func (s *Server) changePause(name, path string, pause, configured bool) error {
	vpn, tunnel := configurator.VPNByService(name)
	if pause {
		if err := writeConfigAtomic(path+".paused", []byte("paused\n")); err != nil {
			return err
		}
		if tunnel {
			return stopVPN(vpn)
		}
		if s.sup.IsRunning(name) {
			return s.sup.Stop(name)
		}
		return nil
	}
	if configured {
		if tunnel {
			if err := applyWGConfig(vpn); err != nil {
				return err
			}
		} else if !s.sup.IsRunning(name) {
			spec := configurator.ManagedProcesses[name]
			if err := s.sup.Start(name, spec.Cmd, spec.Args); err != nil {
				return err
			}
		}
	}
	return clearPause(path)
}

// disableProcess останавливает процесс и обнуляет его конфиг.
func (s *Server) disableProcess(spec configurator.ProcessSpec) error {
	if s.sup.IsRunning(spec.Name) {
		if err := s.sup.Stop(spec.Name); err != nil {
			return err
		}
	}
	if spec.Name == configurator.Socks5Process.Name {
		// Статистика ключуется именем пользователя; у выключенного сервиса пользователей нет.
		metrics.RetainSocks5Users(nil)
	}
	return writeConfigAtomic(spec.ConfigPath, nil)
}

func (s *Server) handleServiceStop(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if _, ok := configurator.ManagedProcesses[name]; !ok {
		writeJSONError(w, http.StatusBadRequest,
			"unknown or unsupported service %q (supported: %s)", name, strings.Join(configurator.ManagedNames(), ", "))
		return
	}

	lock := s.sup.LockService(name)
	lock.Lock()
	defer lock.Unlock()

	if err := s.sup.Stop(name); err != nil {
		writeJSONError(w, http.StatusConflict, "%v", err)
		return
	}
	writeJSON(w, map[string]string{"status": "stopped", "service": name})
}
