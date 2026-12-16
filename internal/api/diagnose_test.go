package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// fakeSocks поднимает на 127.0.0.1 подставной SOCKS5-сервер и возвращает его порт.
//
// method — ответ на приветствие. reply — ответ на запрос (CONNECT), если до него дошло;
// nil означает «закрыть соединение, ничего не ответив». Запрос клиента уходит в канал
// requests — по нему тест проверяет, КУДА проба просилась.
//
// Ответы задаются на уровне SOCKS5-протокола, включая поведение 3proxy с auth strong.
func fakeSocks(t *testing.T, method, reply []byte) (port int, requests <-chan []byte) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	reqs := make(chan []byte, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

				greeting := make([]byte, 3)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				if _, err := conn.Write(method); err != nil {
					return
				}
				if len(method) < 2 || method[1] != 0x00 {
					return // метод не принят — до запроса дело не доходит
				}

				request := make([]byte, 10) // VER CMD RSV ATYP=1 ADDR(4) PORT(2)
				if _, err := io.ReadFull(conn, request); err != nil {
					return
				}
				reqs <- request
				if reply != nil {
					_, _ = conn.Write(reply)
				}
			}()
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, reqs
}

// socksReply — ответ сервера на CONNECT с кодом rep (BND = 0.0.0.0:0).
func socksReply(rep byte) []byte { return []byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0} }

func TestSocks5AuthCheckAcceptsRefusedMethod(t *testing.T) {
	// 0x05 0xFF — «подходящих методов нет»: строгий сервер отказывает уже на приветствии.
	port, _ := fakeSocks(t, []byte{0x05, 0xFF}, nil)

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckOK {
		t.Fatalf("status = %q (%s), want ok", got.Status, got.Detail)
	}
}

// TestSocks5AuthCheckAccepts3proxyDenial моделирует 3proxy с auth strong:
// метод 0x00 допускается на приветствии, а CONNECT без учётных данных получает REP=0x02.
func TestSocks5AuthCheckAccepts3proxyDenial(t *testing.T) {
	port, _ := fakeSocks(t, []byte{0x05, 0x00}, socksReply(0x02))

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckOK {
		t.Fatalf("status = %q (%s), want ok: так отвечает исправный 3proxy", got.Status, got.Detail)
	}
}

// TestSocks5AuthCheckFlagsOpenProxy — открытый прокси выполняет запрос без авторизации.
func TestSocks5AuthCheckFlagsOpenProxy(t *testing.T) {
	port, _ := fakeSocks(t, []byte{0x05, 0x00}, socksReply(0x00))

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckFail {
		t.Fatalf("status = %q, want fail: прокси обслужил запрос без авторизации", got.Status)
	}
}

// TestSocks5AuthCheckFlagsOpenProxyWithUnreachableTarget — «сеть/хост недоступны» и
// «отказ в соединении» тоже приговор: прокси принял запрос без авторизации и пошёл
// соединяться, просто цель не ответила.
func TestSocks5AuthCheckFlagsOpenProxyWithUnreachableTarget(t *testing.T) {
	for _, rep := range []byte{0x03, 0x04, 0x05, 0x06} {
		port, _ := fakeSocks(t, []byte{0x05, 0x00}, socksReply(rep))

		got := socks5AuthCheck(context.Background(), port)

		if got.Status != CheckFail {
			t.Errorf("REP=%#x: status = %q, want fail", rep, got.Status)
		}
	}
}

// TestSocks5AuthCheckDoesNotGuessOnSilence — тишина в ответ на запрос не доказывает ни
// отказа, ни открытости: это warn, а не ok.
func TestSocks5AuthCheckDoesNotGuessOnSilence(t *testing.T) {
	port, _ := fakeSocks(t, []byte{0x05, 0x00}, nil)

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckWarn {
		t.Fatalf("status = %q, want warn", got.Status)
	}
}

// TestSocks5AuthProbeTargetsPublicAddress — запрос обязан идти на ПУБЛИЧНЫЙ адрес.
// На внутренние сети шаблон 3proxy ставит deny, и он отвечает тем же REP=0x02, что и
// отказ в авторизации: с внутренней целью открытый прокси выглядел бы исправным.
func TestSocks5AuthProbeTargetsPublicAddress(t *testing.T) {
	port, requests := fakeSocks(t, []byte{0x05, 0x00}, socksReply(0x02))

	_ = socks5AuthCheck(context.Background(), port)

	select {
	case req := <-requests:
		if req[1] != 0x01 || req[3] != 0x01 {
			t.Fatalf("ожидался CONNECT на IPv4, получено %x", req)
		}
		ip := net.IP(req[4:8])
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			t.Errorf("проба просилась на %s: на внутренние адреса шаблон отвечает deny, "+
				"и открытый прокси сошёл бы за исправный", ip)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("проба не дошла до запроса")
	}
}

func TestSocks5AuthCheckFlagsNonSocksResponder(t *testing.T) {
	// Что-то слушает порт, но это не SOCKS5 — например, чужой сервис занял 1080.
	port, _ := fakeSocks(t, []byte{0x16, 0x03}, nil)

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckFail {
		t.Fatalf("status = %q, want fail", got.Status)
	}
}

func TestSocks5AuthCheckFailsOnClosedPort(t *testing.T) {
	// Занимаем порт и сразу отпускаем — шанс, что его перехватят за микросекунды, мал.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	got := socks5AuthCheck(context.Background(), port)

	if got.Status != CheckFail {
		t.Fatalf("status = %q, want fail", got.Status)
	}
}

func TestDiagnoseRejectsUnknownService(t *testing.T) {
	ts := newTestServer(t)

	for _, svc := range []string{"", "ssh", "openvpn", "wireguard2"} {
		resp := do(t, ts, http.MethodGet, "/api/v1/diagnose?service="+svc, testToken, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("service=%q: got %d, want 400", svc, resp.StatusCode)
		}
	}
}

// TestDiagnoseSkipsDependentChecks — когда процесс лежит, пробы, которые без него
// бессмысленны, обязаны помечаться skip, а не fail. Разница существенная для UI:
// «пропущено» не отправляет владельца чинить то, что не проверялось.
func TestDiagnoseSkipsDependentChecks(t *testing.T) {
	ts := newTestServer(t) // супервизор пуст: socks5 не запущен

	resp := do(t, ts, http.MethodGet, "/api/v1/diagnose?service=socks5", testToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got %d, want 200", resp.StatusCode)
	}

	var body DiagnoseResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("разбор ответа: %v", err)
	}

	byID := map[string]Check{}
	for _, c := range body.Checks {
		byID[c.ID] = c
	}

	if byID["process"].Status != CheckFail {
		t.Errorf("process = %q, want fail", byID["process"].Status)
	}
	if byID["auth"].Status != CheckSkip {
		t.Errorf("auth = %q, want skip — процесс не запущен, проверять нечего", byID["auth"].Status)
	}
}

// TestDiagnoseAlwaysNamesTheService проверяет соответствие ответа запрошенному сервису.
func TestDiagnoseAlwaysNamesTheService(t *testing.T) {
	ts := newTestServer(t)

	for _, svc := range []string{"socks5", "mtproxy", "wireguard", "amnezia_wg"} {
		resp := do(t, ts, http.MethodGet, "/api/v1/diagnose?service="+svc, testToken, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("service=%s: got %d, want 200", svc, resp.StatusCode)
		}

		var body DiagnoseResponse
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("service=%s: разбор ответа: %v", svc, err)
		}
		if body.Service != svc {
			t.Errorf("service в ответе = %q, want %q", body.Service, svc)
		}
		if len(body.Checks) == 0 {
			t.Errorf("service=%s: пустой список проверок", svc)
		}
		for _, c := range body.Checks {
			switch c.Status {
			case CheckOK, CheckFail, CheckWarn, CheckSkip:
			default:
				t.Errorf("service=%s, check=%s: неизвестный статус %q", svc, c.ID, c.Status)
			}
		}
	}
}

// TestProbeDialTargetsLoopbackOnly ограничивает диагностические пробы локальным узлом.
func TestProbeDialTargetsLoopbackOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	conn, err := probeDial(context.Background(), port)
	if err != nil {
		t.Fatalf("probeDial: %v", err)
	}
	defer conn.Close()

	host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		t.Fatalf("разбор адреса: %v", err)
	}
	if !net.ParseIP(host).IsLoopback() {
		t.Errorf("проба ушла на %s — она обязана ходить только на 127.0.0.1", host)
	}
}
