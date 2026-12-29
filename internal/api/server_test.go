package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/supervisor"
)

// HTTP-обработчики проверяются через httptest с изолированными системными зависимостями.

const testToken = "s3cret-token"

func TestTokenHash(t *testing.T) {
	raw, err := TokenHash(testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", raw)
	fromEnv, err := TokenHash("", digest)
	if err != nil || raw != fromEnv {
		t.Fatal("authentication modes disagree")
	}
	for _, args := range [][2]string{{"", ""}, {testToken, digest}, {"", "1234"}, {"", strings.Repeat("x", 64)}} {
		if _, err := TokenHash(args[0], args[1]); err == nil {
			t.Fatal("accepted invalid token settings")
		}
	}
	ts := newTestServer(t, func(s *Server) { s.tokenHash = fromEnv })
	if resp := do(t, ts, "GET", "/health", digest, nil); resp.StatusCode != 401 {
		t.Fatal("accepted digest as bearer token")
	}
	resp := do(t, ts, "GET", "/health", testToken, nil)
	var health struct{ Revisions map[string]string }
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil || len(health.Revisions) != 4 {
		t.Fatalf("revisions missing: %v", err)
	}
}

func TestPauseAndResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.cfg")
	spec := configurator.ProcessSpec{Name: "pause_test", Cmd: "sleep", Args: []string{"60"}, ConfigPath: path}
	configurator.ManagedProcesses[spec.Name] = spec
	defer delete(configurator.ManagedProcesses, spec.Name)
	s := NewServer(supervisor.NewSupervisor(), sha256.Sum256([]byte(testToken)), "test", 0)
	defer s.sup.StopAll()
	s.applyPorts = func(_, _ []int) error { return nil }
	call := func(action, tag string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/services/"+action+"?name="+spec.Name, nil)
		r.Header.Set("Authorization", "Bearer "+testToken)
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, r)
		if w.Code != want || (want == 200 && w.Header().Get("ETag") != tag) {
			t.Fatalf("%s: %d %v", action, w.Code, w.Header())
		}
	}
	tag := fmt.Sprintf("%q", revision([]byte("first")))
	if err := writeConfigAtomic(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	call("pause", "", 412)
	call("pause", "stale", 412)
	call("pause", tag, 200)
	call("pause", tag, 200)
	call("start", "", 409)
	if configurator.ConfigPresent(path) || !configurator.Paused(path) {
		t.Fatal("paused service must not start on boot")
	}
	handler := syncHandler(s, syncSpec[[]byte]{
		decode: io.ReadAll, lockKey: func([]byte) string { return spec.Name },
		cfgPath: func([]byte) string { return path }, render: func(b []byte) ([]byte, error) { return b, nil },
		apply: func(_, _, _ []byte) error { t.Fatal("started during pause"); return nil },
	})
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest("POST", "/", strings.NewReader("second")))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	call("resume", tag, 412)
	tag = fmt.Sprintf("%q", revision([]byte("second")))
	call("resume", tag, 200)
	call("resume", tag, 200)
	if !configurator.ConfigPresent(path) || !s.sup.IsRunning(spec.Name) {
		t.Fatal("resume did not restore the service")
	}
	call("pause", tag, 200)
	if s.sup.IsRunning(spec.Name) {
		t.Fatal("did not stop service")
	}
}

func TestConditionalSync(t *testing.T) {
	s := NewServer(supervisor.NewSupervisor(), sha256.Sum256([]byte(testToken)), "test", 0)
	s.applyPorts = func(_, _ []int) error { return nil }
	path := filepath.Join(t.TempDir(), "service.cfg")
	applied := 0
	handler := syncHandler(s, syncSpec[[]byte]{
		decode:  io.ReadAll,
		lockKey: func([]byte) string { return "test" },
		cfgPath: func([]byte) string { return path },
		render:  func(b []byte) ([]byte, error) { return b, nil },
		apply:   func(_, _, _ []byte) error { applied++; return nil },
	})
	sync := func(tag, cfg string, status int) string {
		t.Helper()
		req := httptest.NewRequest("POST", "/", strings.NewReader(cfg))
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != status {
			t.Fatalf("got %d, want %d", w.Code, status)
		}
		return w.Header().Get("ETag")
	}
	first := sync("\"empty\"", "a", 200)
	if first != fmt.Sprintf("\"%x\"", sha256.Sum256([]byte("a"))) || sync("\"empty\"", "a", 200) != first {
		t.Fatal("missing or unstable ETag")
	}
	sync("\"empty\"", "b", 412)
	sync("*", "b", 412)
	if cfg, _ := os.ReadFile(path); string(cfg) != "a" || applied != 2 {
		t.Fatal("stale update changed state")
	}
	sync(first, "b", 200)
	sync(first, "c", 412)
	sync("", "legacy", 200)
	path = filepath.Dir(path)
	sync("", "bad read", 500)
}

// newTestServer поднимает агента на httptest. opts правят Server до старта (подмена
// проверок VPN, запуск сервиса в супервизоре).
func newTestServer(t *testing.T, opts ...func(*Server)) *httptest.Server {
	t.Helper()
	sup := supervisor.NewSupervisor()
	t.Cleanup(sup.StopAll)

	srv := NewServer(sup, sha256.Sum256([]byte(testToken)), "inst-1", 1700000000)
	// Без подмены degraded читал бы настоящие /etc/wireguard и сеть машины, где идёт тест,
	// а открытие портов звало бы nft, которого здесь нет.
	srv.vpnConfigured = func(configurator.VPNInterface) bool { return false }
	srv.applyPorts = func(_, _ []int) error { return nil }
	for _, opt := range opts {
		opt(srv)
	}
	ts := httptest.NewServer(srv.Routes())
	t.Cleanup(ts.Close)
	return ts
}

// healthDegraded — поле degraded из /health; nil, если его в ответе нет.
func healthDegraded(t *testing.T, ts *httptest.Server) []string {
	t.Helper()
	resp := do(t, ts, http.MethodGet, "/health", testToken, nil)
	var got struct {
		Degraded []string `json:"degraded"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("разбор ответа: %v", err)
	}
	return got.Degraded
}

func do(t *testing.T, ts *httptest.Server, method, path, token string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, body)
	if err != nil {
		t.Fatalf("собрать запрос: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("запрос %s %s: %v", method, path, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// authedRoutes — все маршруты агента. Публичных среди них больше нет.
//
// POST /api/v1/system/restart сознательно НЕ в списке: его хендлер вызывает os.Exit(0),
// и если авторизация окажется сломана, тестовый бинарник просто исчезнет посреди прогона
// вместо того, чтобы показать провал. Он проверяется отдельно, ниже.
var authedRoutes = []struct {
	method string
	path   string
}{
	{http.MethodGet, "/health"},
	{http.MethodGet, "/api/v1/system/info"},
	{http.MethodPost, "/api/v1/services/start?name=socks5"},
	{http.MethodPost, "/api/v1/services/stop?name=socks5"},
	{http.MethodPost, "/api/v1/services/disable?name=socks5"},
	{http.MethodGet, "/api/v1/metrics"},
	{http.MethodGet, "/api/v1/diagnose?service=socks5"},
	{http.MethodPost, "/api/v1/wireguard/sync"},
	{http.MethodPost, "/api/v1/socks5/sync"},
	{http.MethodPost, "/api/v1/mtproxy/sync"},
}

func TestEveryRouteRequiresToken(t *testing.T) {
	ts := newTestServer(t)

	for _, rt := range authedRoutes {
		t.Run(rt.path, func(t *testing.T) {
			for name, token := range map[string]string{"без токена": "", "чужой токен": "wrong"} {
				resp := do(t, ts, rt.method, rt.path, token, nil)
				if resp.StatusCode != http.StatusUnauthorized {
					t.Errorf("%s: got %d, want 401", name, resp.StatusCode)
				}
			}
		})
	}
}

// TestHealthIsNotPublic проверяет, что ответ без авторизации не раскрывает
// версию и идентификатор запуска узла.
func TestHealthIsNotPublic(t *testing.T) {
	ts := newTestServer(t)

	resp := do(t, ts, http.MethodGet, "/health", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("/health без токена вернул %d, want 401", resp.StatusCode)
	}

	body, _ := io.ReadAll(resp.Body)
	for _, leak := range []string{"instance_id", "version", "inst-1"} {
		if strings.Contains(string(body), leak) {
			t.Errorf("ответ 401 утёк полем %q: %s", leak, body)
		}
	}
}

func TestHealthWithTokenReportsIdentity(t *testing.T) {
	ts := newTestServer(t)

	resp := do(t, ts, http.MethodGet, "/health", testToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var got map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("разбор ответа: %v", err)
	}
	if got["status"] != "ok" {
		t.Errorf("status = %v, want ok", got["status"])
	}
	if got["instance_id"] != "inst-1" {
		t.Errorf("instance_id = %v — контроллер использует его для обнаружения перезапуска", got["instance_id"])
	}
	if _, present := got["degraded"]; present {
		// Пустое поле в каждом ответе приучает его не читать.
		t.Error("degraded не должен появляться, когда всё поднялось")
	}
}

// TestDegradedVPNClearsAfterResync проверяет пересчёт degraded при каждом запросе.
func TestDegradedVPNClearsAfterResync(t *testing.T) {
	var up atomic.Bool // запросы обслуживает горутина httptest-сервера
	ts := newTestServer(t, func(s *Server) {
		s.vpnConfigured = func(v configurator.VPNInterface) bool { return v.Service == "wireguard" }
		s.vpnUp = func(configurator.VPNInterface) bool { return up.Load() }
	})

	if got := healthDegraded(t, ts); !slices.Equal(got, []string{"wireguard"}) {
		t.Fatalf("degraded = %v, want [wireguard]: конфиг есть, интерфейса нет", got)
	}

	up.Store(true) // ресинк поднял wg0
	if got := healthDegraded(t, ts); got != nil {
		t.Errorf("degraded = %v после подъёма интерфейса, want пусто", got)
	}
}

// TestDegradedProcessThatDoesNotStart проверяет различие между намерением запуска
// и фактически работающим процессом.
func TestDegradedProcessThatDoesNotStart(t *testing.T) {
	var sup *supervisor.Supervisor
	ts := newTestServer(t, func(s *Server) {
		sup = s.sup
		if err := sup.Start("socks5", "no-such-binary-for-agent-test", nil); err != nil {
			t.Fatalf("Start: %v", err)
		}
	})

	if got := healthDegraded(t, ts); !slices.Equal(got, []string{"socks5"}) {
		t.Fatalf("degraded = %v, want [socks5]: намерение есть, процесса нет", got)
	}

	// Остановленный владельцем сервис — не поломка.
	if err := sup.Stop("socks5"); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if got := healthDegraded(t, ts); got != nil {
		t.Errorf("degraded = %v после services/stop, want пусто", got)
	}
}

func TestUnknownServiceIsRejected(t *testing.T) {
	ts := newTestServer(t)

	for _, path := range []string{
		"/api/v1/services/start?name=sshd",
		"/api/v1/services/stop?name=sshd",
		"/api/v1/services/start", // имя вообще не передано
		"/api/v1/services/disable?name=sshd",
		"/api/v1/services/disable?name=wg0", // интерфейс, а не имя сервиса
		"/api/v1/services/disable",
	} {
		resp := do(t, ts, http.MethodPost, path, testToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", path, resp.StatusCode)
		}
	}
}

// TestRestartRequiresToken проверяется отдельно от общей таблицы: хендлер делает
// os.Exit(0), поэтому обращаться к нему с ВЕРНЫМ токеном в тестах нельзя.
func TestRestartRequiresToken(t *testing.T) {
	ts := newTestServer(t)

	resp := do(t, ts, http.MethodPost, "/api/v1/system/restart", "wrong", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", resp.StatusCode)
	}
}

// NAT входит в /diagnose; отдельный сетевой endpoint для него не регистрируется.
func TestNATStatusRouteNotRegistered(t *testing.T) {
	ts := newTestServer(t)

	resp := do(t, ts, http.MethodGet, "/api/v1/firewall/nat/status?interface=wg0", testToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("got %d, want 404", resp.StatusCode)
	}
}

func TestSyncRejectsUnknownFields(t *testing.T) {
	if _, err := configurator.DecodeSocks5SyncRequest(strings.NewReader("{\"port\":1080} {}")); err == nil {
		t.Fatal("ignored trailing JSON")
	}
	ts := newTestServer(t)

	// Неизвестное поле должно давать 400 вместо частичного применения запроса.
	body := strings.NewReader(`{"port":1080,"users":[],"surprise":1}`)
	resp := do(t, ts, http.MethodPost, "/api/v1/socks5/sync", testToken, body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", resp.StatusCode)
	}
}

// TestSyncRejectsOversizedBody — MaxBytesReader на 1 МБ стоит перед разбором, значит
// гигантское тело отбивается до любой работы с памятью и диском.
func TestSyncRejectsOversizedBody(t *testing.T) {
	ts := newTestServer(t)

	huge := `{"port":1080,"users":[` + strings.Repeat(`{"username":"u","password":"p"},`, 60000) + `]}`
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/socks5/sync", strings.NewReader(huge))
	if err != nil {
		t.Fatalf("собрать запрос: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)

	resp, err := ts.Client().Do(req)
	if err != nil {
		// Сервер оборвал передачу, не дочитав тело, — это тоже отказ, цель достигнута.
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("got %d, want 400", resp.StatusCode)
	}
}

func TestErrorsAreJSON(t *testing.T) {
	ts := newTestServer(t)

	// Ошибка API должна сохранять JSON-контракт и непустое поле error.
	resp := do(t, ts, http.MethodPost, "/api/v1/services/start?name=sshd", testToken, nil)

	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("ответ не разобрался как JSON: %v", err)
	}
	if body.Error == "" {
		t.Error("поле error не должно быть пустым")
	}
}

// TestWriteConfigAtomicPermissions фиксирует главный инвариант записи конфигов.
//
// В 3proxy.cfg лежат пароли SOCKS открытым текстом (CL:), в telemt.toml — секреты всех
// устройств. Файл не должен ни на мгновение появиться на своём пути с правами шире 0600,
// поэтому chmod идёт до rename, а не после.
//
// Проверка POSIX-прав выполняется только на Unix; Windows использует другую модель прав.
func TestWriteConfigAtomicPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX-права на Windows не поддерживаются — проверяется в CI на Linux")
	}

	dir := filepath.Join(t.TempDir(), "nested")
	path := filepath.Join(dir, "secret.cfg")

	if err := writeConfigAtomic(path, []byte("users admin:CL:hunter2\n")); err != nil {
		t.Fatalf("writeConfigAtomic: %v", err)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Errorf("права файла %o, want 600", perm)
	}

	di, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := di.Mode().Perm(); perm != 0700 {
		t.Errorf("права директории %o, want 700", perm)
	}
}

func TestWriteConfigAtomicLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg")

	for range 3 {
		if err := writeConfigAtomic(path, []byte("x")); err != nil {
			t.Fatalf("writeConfigAtomic: %v", err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("в директории %d файлов, want 1 — остались временные хвосты", len(entries))
	}
}
