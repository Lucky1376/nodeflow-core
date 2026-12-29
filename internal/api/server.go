package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/firewall"
	"github.com/Lucky1376/nodeflow-core/internal/netutils"
	"github.com/Lucky1376/nodeflow-core/internal/supervisor"
)

// Server объединяет зависимости HTTP-обработчиков и позволяет заменять системные
// операции в тестах.
type Server struct {
	sup        *supervisor.Supervisor
	tokenHash  [sha256.Size]byte
	instanceID string
	startedAt  int64
	version    string

	// Проверки VPN для degraded в /health (см. degradedServices). Полями, а не прямыми
	// вызовами — чтобы тест подставил «конфиг есть, интерфейса нет», не трогая /etc и
	// сеть машины, на которой идёт. В бою — диск и netlink.
	vpnConfigured func(configurator.VPNInterface) bool
	vpnUp         func(configurator.VPNInterface) bool

	// applyPorts открывает со стороны WAN порты включённых сервисов (в бою —
	// firewall.SetServicePorts; тест подменяет, nft есть только в Linux-контейнере).
	// portsMu объединяет чтение конфигураций и обновление nftables, чтобы устаревший
	// набор портов не мог перезаписать более новый при параллельных sync.
	applyPorts func(tcp, udp []int) error
	portsMu    sync.Mutex
}

func TokenHash(token, digest string) ([sha256.Size]byte, error) {
	if token != "" && digest == "" {
		return sha256.Sum256([]byte(token)), nil
	}
	b, err := hex.DecodeString(digest)
	if token != "" || err != nil || len(b) != sha256.Size {
		return [sha256.Size]byte{}, errors.New("set either AGENT_TOKEN or a valid AGENT_TOKEN_SHA256")
	}
	return [sha256.Size]byte(b), nil
}

func NewServer(sup *supervisor.Supervisor, tokenHash [sha256.Size]byte, instanceID string, startedAt int64) *Server {
	version := os.Getenv("AGENT_VERSION")
	if version == "" {
		version = "1.0.0"
	}
	return &Server{
		sup:        sup,
		tokenHash:  tokenHash,
		instanceID: instanceID,
		startedAt:  startedAt,
		version:    version,
		vpnConfigured: func(v configurator.VPNInterface) bool {
			return configurator.ConfigPresent(v.ConfigPath())
		},
		vpnUp: func(v configurator.VPNInterface) bool {
			return netutils.InterfaceUp(v.Interface)
		},
		applyPorts: firewall.SetServicePorts,
	}
}

// RefreshServicePorts открывает снаружи порты ровно тех сервисов, у которых сейчас есть
// конфиг, и закрывает остальные. Вызывается при старте, после каждого */sync и после
// /services/disable: источник правды — файлы на диске, а не то, что прислали последним.
func (s *Server) RefreshServicePorts() error {
	s.portsMu.Lock()
	defer s.portsMu.Unlock()

	var tcp, udp []int
	for _, p := range configurator.EnabledServicePorts() {
		if p.Proto == "udp" {
			udp = append(udp, p.Port)
		} else {
			tcp = append(tcp, p.Port)
		}
	}
	return s.applyPorts(tcp, udp)
}

// Routes собирает маршруты агента. Ни одного публичного эндпоинта здесь нет осознанно —
// см. комментарий к handleHealth.
func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", s.auth(s.handleHealth))

	mux.HandleFunc("GET /api/v1/system/info", s.auth(s.handleSystemInfo))
	mux.HandleFunc("POST /api/v1/system/restart", s.auth(s.handleRestart))

	mux.HandleFunc("POST /api/v1/services/start", s.auth(s.handleServiceStart))
	mux.HandleFunc("POST /api/v1/services/stop", s.auth(s.handleServiceStop))
	mux.HandleFunc("POST /api/v1/services/disable", s.auth(s.handleServiceDisable))
	mux.HandleFunc("POST /api/v1/services/pause", s.auth(s.setPaused(true)))
	mux.HandleFunc("POST /api/v1/services/resume", s.auth(s.setPaused(false)))

	mux.HandleFunc("GET /api/v1/metrics", s.auth(s.handleMetrics))
	mux.HandleFunc("GET /api/v1/diagnose", s.auth(s.handleDiagnose))

	mux.HandleFunc("POST /api/v1/wireguard/sync", s.auth(syncHandler(s, s.wgSyncSpec())))
	mux.HandleFunc("POST /api/v1/socks5/sync", s.auth(syncHandler(s, s.socks5SyncSpec())))
	mux.HandleFunc("POST /api/v1/mtproxy/sync", s.auth(syncHandler(s, s.mtproxySyncSpec())))

	return mux
}

const bearerPrefix = "Bearer "

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, bearerPrefix) {
			writeJSONError(w, http.StatusUnauthorized, "missing authorization header")
			return
		}
		got := strings.TrimPrefix(header, bearerPrefix)
		digest := sha256.Sum256([]byte(got))
		if got == "" || subtle.ConstantTimeCompare(digest[:], s.tokenHash[:]) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		next(w, r)
	}
}

// apiErr — отказ с конкретным HTTP-статусом из шага, который сам по себе не умеет
// отвечать в сеть (например, проверка состояния системы внутри syncHandler).
type apiErr struct {
	status int
	msg    string
}

func errf(status int, format string, a ...any) *apiErr {
	return &apiErr{status: status, msg: fmt.Sprintf(format, a...)}
}

// maxSyncBody — Zero Trust: тело любого sync ограничено 1 МБ.
const maxSyncBody = 1 << 20

// syncSpec описывает то, чем три */sync отличаются друг от друга. Всё остальное —
// общий скелет в syncHandler.
type syncSpec[T any] struct {
	decode  func(io.Reader) (T, error)
	lockKey func(T) string
	cfgPath func(T) string
	render  func(T) ([]byte, error)

	// preApply выполняется ПОД локом и ДО любой записи на диск. Нужен там, где отказ
	// зависит от состояния системы, а не только от тела запроса: смена Address у уже
	// поднятого wg0 должна вернуть 409, а не записать конфиг, который молча не применится.
	preApply func(T) *apiErr

	// apply получает прежний конфиг (пустой, если файла не было) — mtproxy решает по нему,
	// менялось ли не-hot-reload поле и нужен ли рестарт.
	apply func(req T, oldCfg, newCfg []byte) error
}

// syncHandler — общий скелет всех */sync. Свободная функция, а не метод: методы в Go
// не могут иметь собственных параметров типа.
//
// Все sync используют лок сервиса и атомарную запись с правами 0600: конфигурации
// содержат пароли SOCKS и секреты MTProxy.
func syncHandler[T any](s *Server, spec syncSpec[T]) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxSyncBody)

		req, err := spec.decode(r.Body)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "%v", err)
			return
		}

		// Сериализуем операции над сервисом: параллельные sync не должны переписывать
		// конфиг и применять его наперегонки (lost update). Разные сервисы и разные
		// интерфейсы друг друга не блокируют.
		lock := s.sup.LockService(spec.lockKey(req))
		lock.Lock()
		defer lock.Unlock()

		if spec.preApply != nil {
			if e := spec.preApply(req); e != nil {
				writeJSONError(w, e.status, "%s", e.msg)
				return
			}
		}

		newCfg, err := spec.render(req)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to render config: %v", err)
			return
		}

		path := spec.cfgPath(req)
		oldCfg, ok := checkRevision(w, r, path, newCfg)
		if !ok {
			return
		}

		if err := writeConfigAtomic(path, newCfg); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "%v", err)
			return
		}

		// Разрешаем выдавать и отзывать доступ на паузе, не запуская сервис.
		var applyErr error
		if !configurator.Paused(path) {
			applyErr = spec.apply(req, oldCfg, newCfg)
		}
		// Порт соответствует сохранённой конфигурации даже при ошибке apply,
		// чтобы следующий sync мог применить её без изменения внешних портов.
		portsErr := s.RefreshServicePorts()

		if applyErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "%v", applyErr)
			return
		}
		if portsErr != nil {
			// Конфиг применён, но порт снаружи может быть закрыт — это не «synchronized».
			writeJSONError(w, http.StatusInternalServerError, "applied, but firewall ports not updated: %v", portsErr)
			return
		}

		w.Header().Set("ETag", `"`+revision(newCfg)+`"`)
		writeJSON(w, map[string]string{"status": "synchronized"})
	}
}

func revision(cfg []byte) string {
	if len(cfg) == 0 {
		return "empty"
	}
	return fmt.Sprintf("%x", sha256.Sum256(cfg))
}

func readConfig(path string) ([]byte, error) {
	cfg, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return cfg, err
}

// Под локом сервиса. Повтор после потери ответа безопасен, если записан тот же конфиг.
func checkRevision(w http.ResponseWriter, r *http.Request, path string, next []byte) ([]byte, bool) {
	old, err := readConfig(path)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot read current config")
		return nil, false
	}
	if tags := r.Header.Values("If-Match"); len(tags) > 0 &&
		(len(tags) != 1 || tags[0] != `"`+revision(old)+`"`) && !bytes.Equal(old, next) {
		writeJSONError(w, http.StatusPreconditionFailed, "service configuration changed")
		return nil, false
	}
	return old, true
}

// writeConfigAtomic создаёт директорию конфига 0700 и атомарно пишет сам файл 0600.
func writeConfigAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("failed to create config dir: %w", err)
	}
	if err := writeFileAtomic(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}
	return nil
}

// writeFileAtomic пишет во временный файл в той же директории и атомарно переименовывает.
// Исключает чтение полузаписанного конфига (telemt/3proxy/wg-quick при рестарте/restore)
// и совпадает с тем, как сам telemt пишет config (tmp+rename) — его watcher ловит rename.
//
// perm применяется до rename, поэтому файл никогда не появляется на своём пути с более
// широкими правами, чем нужно.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // подчистит, если rename не дошёл
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
