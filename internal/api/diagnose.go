package api

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/firewall"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
)

// Диагностика выполняется локально на узле: проверки обращаются только к loopback,
// системным интерфейсам и локальным API сервисов. Ответ содержит структурированные
// результаты, а представление для пользователя определяет внешний контроллер.

type CheckStatus string

const (
	CheckOK   CheckStatus = "ok"
	CheckFail CheckStatus = "fail"
	CheckWarn CheckStatus = "warn"
	CheckSkip CheckStatus = "skip"
)

type Check struct {
	ID        string      `json:"id"`
	Status    CheckStatus `json:"status"`
	Detail    string      `json:"detail,omitempty"`
	LatencyMs int64       `json:"latency_ms,omitempty"`
}

type DiagnoseResponse struct {
	Service string  `json:"service"`
	Checks  []Check `json:"checks"`
}

const (
	probeDialTimeout      = 2 * time.Second
	probeHandshakeTimeout = 5 * time.Second
)

func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	service := r.URL.Query().Get("service")

	var checks []Check
	switch {
	case service == configurator.Socks5Process.Name:
		checks = s.diagnoseSocks5(r.Context())
	case service == configurator.MTProxyProcess.Name:
		checks = s.diagnoseMTProxy(r.Context())
	default:
		vpn, ok := configurator.VPNByService(service)
		if !ok {
			writeJSONError(w, http.StatusBadRequest,
				"unknown service %q (expected wireguard, amnezia_wg, socks5 or mtproxy)", service)
			return
		}
		checks = diagnoseVPN(vpn)
	}

	writeJSON(w, DiagnoseResponse{Service: service, Checks: checks})
}

// --- WireGuard / AmneziaWG ---

func diagnoseVPN(vpn configurator.VPNInterface) []Check {
	peers, up := metrics.GetVPNStats(vpn.Interface, vpn.Tool)

	checks := []Check{boolCheck("interface", up, vpn.Interface, vpn.Interface+" is down")}

	if up {
		checks = append(checks, Check{
			ID:     "peers",
			Status: CheckOK,
			Detail: fmt.Sprintf("%d", len(peers)),
		})
	} else {
		checks = append(checks, Check{ID: "peers", Status: CheckSkip})
	}

	// Форвардинг проверяется отдельно от NAT: entrypoint.sh предупреждает о нём в логах
	// контейнера, которые владелец не читает, а симптом («туннель есть, интернета нет»)
	// неотличим от ненастроенного NAT.
	checks = append(checks, ipForwardCheck())
	checks = append(checks, natCheck())
	return checks
}

func ipForwardCheck() Check {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return Check{ID: "ip_forward", Status: CheckWarn, Detail: err.Error()}
	}
	if strings.TrimSpace(string(raw)) == "1" {
		return Check{ID: "ip_forward", Status: CheckOK}
	}
	return Check{ID: "ip_forward", Status: CheckFail, Detail: "net.ipv4.ip_forward=0"}
}

func natCheck() Check {
	ready, err := firewall.CheckNATStatus()
	if err != nil {
		// Ошибка nft означает незавершённую проверку, а не подтверждённое отсутствие NAT.
		return Check{ID: "nat", Status: CheckWarn, Detail: err.Error()}
	}
	return boolCheck("nat", ready, "", "masquerade rule not found")
}

// --- SOCKS5 ---

func (s *Server) diagnoseSocks5(ctx context.Context) []Check {
	name := configurator.Socks5Process.Name
	port := configurator.LiveSocks5Port()

	checks := []Check{processCheck(s, name), listenCheck(port)}
	if checks[0].Status != CheckOK || checks[1].Status != CheckOK {
		return append(checks, Check{ID: "auth", Status: CheckSkip})
	}
	return append(checks, socks5AuthCheck(ctx, port))
}

// socksProbeTarget — куда просится CONNECT без авторизации: 1.1.1.1:80.
//
// Адрес обязан быть ПУБЛИЧНЫМ. На внутренние сети в нашем шаблоне 3proxy стоит deny,
// и он отвечает тем же REP=0x02, что и отказ в авторизации, — даже у открытого прокси.
// С внутренней целью проверка стала бы зелёной на любом узле. Само соединение до цели
// устанавливается, только если прокси действительно открыт.
var socksProbeTarget = [6]byte{1, 1, 1, 1, 0, 80}

// socks5AuthCheck проверяет отказ на CONNECT без учётных данных. 3proxy с auth strong
// может выбрать метод 0x00 на приветствии и отклонить сам запрос с REP=0x02, поэтому
// одного согласования метода недостаточно для вывода об открытом прокси.
func socks5AuthCheck(ctx context.Context, port int) Check {
	start := time.Now()
	ms := func() int64 { return time.Since(start).Milliseconds() }

	conn, err := probeDial(ctx, port)
	if err != nil {
		return Check{ID: "auth", Status: CheckFail, Detail: err.Error()}
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(probeHandshakeTimeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return Check{ID: "auth", Status: CheckFail, Detail: "write: " + err.Error()}
	}

	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return Check{ID: "auth", Status: CheckFail, Detail: "read: " + err.Error()}
	}
	if method[0] != 0x05 {
		return Check{ID: "auth", Status: CheckFail, LatencyMs: ms(),
			Detail: fmt.Sprintf("not a SOCKS5 greeting: %#x %#x", method[0], method[1])}
	}

	switch method[1] {
	case 0xFF, 0x02:
		// «Без авторизации» отвергнуто сразу. 0x02 — сервер требует логин/пароль, хотя
		// мы его не предлагали: против RFC 1928, но смысл тот же.
		return Check{ID: "auth", Status: CheckOK, LatencyMs: ms()}
	case 0x00:
		// Это ещё не открытый прокси — так отвечает и исправный 3proxy. Решает запрос.
	default:
		return Check{ID: "auth", Status: CheckWarn, LatencyMs: ms(),
			Detail: fmt.Sprintf("unexpected method %#x", method[1])}
	}

	request := append([]byte{0x05, 0x01, 0x00, 0x01}, socksProbeTarget[:]...)
	if _, err := conn.Write(request); err != nil {
		return Check{ID: "auth", Status: CheckWarn, LatencyMs: ms(), Detail: "write request: " + err.Error()}
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		// Соединение закрыли или не ответили: отказ этим не подтверждён — warn, не ok.
		return Check{ID: "auth", Status: CheckWarn, LatencyMs: ms(),
			Detail: "no reply to an unauthenticated request: " + err.Error()}
	}

	switch reply[1] {
	case 0x02:
		return Check{ID: "auth", Status: CheckOK, LatencyMs: ms()}
	case 0x00:
		return Check{ID: "auth", Status: CheckFail, LatencyMs: ms(), Detail: "proxy serves unauthenticated clients"}
	case 0x03, 0x04, 0x05, 0x06:
		// Прокси принял запрос без авторизации и пытался соединиться: он открыт, просто
		// цель оказалась недоступна.
		return Check{ID: "auth", Status: CheckFail, LatencyMs: ms(),
			Detail: fmt.Sprintf("proxy tried to serve an unauthenticated request (reply %#x)", reply[1])}
	default:
		// 0x01 «общая ошибка» и прочее: нельзя сказать, отказ это в доступе или сбой.
		return Check{ID: "auth", Status: CheckWarn, LatencyMs: ms(),
			Detail: fmt.Sprintf("unexpected reply %#x to an unauthenticated request", reply[1])}
	}
}

// --- MTProxy ---

func (s *Server) diagnoseMTProxy(ctx context.Context) []Check {
	name := configurator.MTProxyProcess.Name
	port := configurator.LiveMTProxyPort()

	checks := []Check{processCheck(s, name), listenCheck(port)}
	if checks[0].Status != CheckOK || checks[1].Status != CheckOK {
		return append(checks, Check{ID: "local_api", Status: CheckSkip}, Check{ID: "fake_tls", Status: CheckSkip})
	}

	checks = append(checks, telemtAPICheck(ctx))

	domain := configurator.LiveMTProxyTLSDomain()
	if domain == "" {
		return append(checks, Check{ID: "fake_tls", Status: CheckSkip, Detail: "tls_domain is not configured yet"})
	}
	return append(checks, fakeTLSCheck(ctx, port, domain))
}

func telemtAPICheck(ctx context.Context) Check {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:9091/v1/users", nil)
	if err != nil {
		return Check{ID: "local_api", Status: CheckWarn, Detail: err.Error()}
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	if err != nil {
		return Check{ID: "local_api", Status: CheckFail, Detail: err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Check{ID: "local_api", Status: CheckFail, Detail: "HTTP " + strconv.Itoa(resp.StatusCode)}
	}
	return Check{ID: "local_api", Status: CheckOK}
}

// fakeTLSCheck выполняет TLS-рукопожатие с SNI домена маскировки через локальный telemt.
// Проверка зависит от внешнего соединения с доменом, поэтому повторяется один раз;
// неподтверждённый результат возвращается как warn.
func fakeTLSCheck(ctx context.Context, port int, domain string) Check {
	if c, ok := tryFakeTLS(ctx, port, domain); ok {
		return c
	}

	// Повтор снижает влияние временных ошибок внешнего соединения.
	select {
	case <-ctx.Done():
		return Check{ID: "fake_tls", Status: CheckSkip, Detail: "client went away"}
	case <-time.After(500 * time.Millisecond):
	}

	c, _ := tryFakeTLS(ctx, port, domain)
	return c
}

func tryFakeTLS(ctx context.Context, port int, domain string) (Check, bool) {
	start := time.Now()
	status, detail := probeFakeTLS(ctx, port, domain)
	if status == CheckOK {
		return Check{
			ID:        "fake_tls",
			Status:    CheckOK,
			Detail:    domain,
			LatencyMs: time.Since(start).Milliseconds(),
		}, true
	}
	return Check{ID: "fake_tls", Status: status, Detail: detail}, false
}

func probeFakeTLS(ctx context.Context, port int, domain string) (CheckStatus, string) {
	conn, err := probeDial(ctx, port)
	if err != nil {
		return CheckFail, err.Error()
	}
	defer conn.Close()

	// InsecureSkipVerify намеренно: домен маскировки предъявляет свой настоящий
	// сертификат, а нас интересует только факт завершённого рукопожатия. Ничего,
	// кроме ClientHello, в это соединение не уходит.
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true, //nolint:gosec // проба маскировки, данные не передаются
		MinVersion:         tls.VersionTLS12,
	})
	_ = tlsConn.SetDeadline(time.Now().Add(probeHandshakeTimeout))

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if strings.Contains(err.Error(), "reset by peer") || strings.Contains(err.Error(), "EOF") {
			return CheckFail, "handshake rejected: " + err.Error()
		}
		return CheckWarn, err.Error()
	}
	return CheckOK, ""
}

// --- Общее ---

func probeDial(ctx context.Context, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: probeDialTimeout}
	return d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// processCheck отдельно проверяет намерение супервизора и фактическое наличие процесса.
func processCheck(s *Server, name string) Check {
	if !s.sup.IsRunning(name) {
		return Check{ID: "process", Status: CheckFail, Detail: "not running"}
	}
	if !s.sup.AliveServices()[name] {
		return Check{ID: "process", Status: CheckFail, Detail: "not alive: fails to start or keeps crashing"}
	}
	return Check{ID: "process", Status: CheckOK}
}

func listenCheck(port int) Check {
	listening, err := metrics.HasTCPListener(port)
	if err != nil {
		return Check{ID: "listen", Status: CheckWarn, Detail: err.Error()}
	}
	return boolCheck("listen", listening, strconv.Itoa(port), fmt.Sprintf("nothing listens on %d", port))
}

func boolCheck(id string, ok bool, okDetail, failDetail string) Check {
	if ok {
		return Check{ID: id, Status: CheckOK, Detail: okDetail}
	}
	return Check{ID: id, Status: CheckFail, Detail: failDetail}
}
