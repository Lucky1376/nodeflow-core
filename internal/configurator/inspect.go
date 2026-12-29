package configurator

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Текущие порты и домены читаются из конфигураций на диске, которые также используются
// для восстановления сервисов после перезапуска контейнера.
const (
	DefaultSocks5Port  = 1080
	DefaultMTProxyPort = 443
)

var (
	// socks -p1080 -46 -ocTCP_NODELAY ...
	reSocksPort = regexp.MustCompile(`(?m)^\s*socks\s+-p(\d+)`)
	// ListenPort = 51820 (шаблон wg/awg общий)
	reWGListenPort = regexp.MustCompile(`(?m)^\s*ListenPort\s*=\s*(\d+)`)
)

func firstSubmatch(re *regexp.Regexp, cfg []byte) (string, bool) {
	m := re.FindSubmatch(cfg)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(string(m[1])), true
}

func portFrom(re *regexp.Regexp, cfg []byte, fallback int) int {
	raw, ok := firstSubmatch(re, cfg)
	if !ok {
		return fallback
	}
	p, err := strconv.Atoi(raw)
	if err != nil || !validPort(p) {
		return fallback
	}
	return p
}

// Socks5Port возвращает порт из отрендеренного конфига 3proxy (или fallback).
func Socks5Port(cfg []byte) int { return portFrom(reSocksPort, cfg, DefaultSocks5Port) }

// MTProxyPort возвращает порт из отрендеренного конфига telemt (или fallback).
func MTProxyPort(cfg []byte) int { return portFrom(reMTPort, cfg, DefaultMTProxyPort) }

// MTProxyTLSDomain возвращает текущий домен маскировки из конфига telemt.
// Пустая строка — конфиг ещё не записан (холодный старт).
func MTProxyTLSDomain(cfg []byte) string {
	d, _ := firstSubmatch(reTLSDomain, cfg)
	return d
}

// readFileOrEmpty: отсутствие конфига — штатное состояние свежего контейнера,
// а не ошибка, о которой стоит сообщать наверх.
func readFileOrEmpty(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

// LiveSocks5Port — порт SOCKS5 по конфигу, лежащему на диске прямо сейчас.
func LiveSocks5Port() int { return Socks5Port(readFileOrEmpty(Socks5ConfigPath)) }

// LiveMTProxyPort — порт MTProxy по конфигу, лежащему на диске прямо сейчас.
func LiveMTProxyPort() int { return MTProxyPort(readFileOrEmpty(MTProxyConfigPath)) }

// LiveMTProxyTLSDomain — домен маскировки по конфигу, лежащему на диске прямо сейчас.
func LiveMTProxyTLSDomain() string { return MTProxyTLSDomain(readFileOrEmpty(MTProxyConfigPath)) }

// WGListenPort возвращает ListenPort из отрендеренного конфига wg/awg (или fallback).
func WGListenPort(cfg []byte, fallback int) int { return portFrom(reWGListenPort, cfg, fallback) }

// ServicePort — порт, на котором сервис принимает клиентов внутри контейнера.
type ServicePort struct {
	Service string
	Proto   string // "tcp" | "udp"
	Port    int
}

// EnabledServicePorts — порты сервисов, включённых на узле прямо сейчас. По ним фаервол
// решает, что открыть снаружи (firewall.SetServicePorts).
//
// У приостановленных сервисов конфиг остаётся на диске, а порт должен быть закрыт.
// Порт берётся из самого конфига. Если он не разобрался — стандартный внутренний порт:
// закрыть порт работающему сервису хуже, чем оставить открытым порт выключенного.
func EnabledServicePorts() []ServicePort {
	return servicePorts(func(path string) []byte {
		if Paused(path) {
			return nil
		}
		return readFileOrEmpty(path)
	})
}

func servicePorts(read func(path string) []byte) []ServicePort {
	var out []ServicePort
	for _, vpn := range VPNInterfaces {
		if cfg := read(vpn.ConfigPath()); len(cfg) > 0 {
			out = append(out, ServicePort{Service: vpn.Service, Proto: "udp", Port: WGListenPort(cfg, vpn.DefaultPort)})
		}
	}
	if cfg := read(Socks5ConfigPath); len(cfg) > 0 {
		out = append(out, ServicePort{Service: Socks5Process.Name, Proto: "tcp", Port: Socks5Port(cfg)})
	}
	if cfg := read(MTProxyConfigPath); len(cfg) > 0 {
		out = append(out, ServicePort{Service: MTProxyProcess.Name, Proto: "tcp", Port: MTProxyPort(cfg)})
	}
	return out
}
