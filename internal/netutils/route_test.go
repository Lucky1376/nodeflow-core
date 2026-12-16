package netutils

import (
	"net"
	"testing"
)

// Разбор вывода `ip route show default` с обязательным именем интерфейса.

func TestDefaultRouteDevReadsRealOutputs(t *testing.T) {
	for out, want := range map[string]string{
		"default via 172.17.0.1 dev eth0 \n":                                       "eth0", // Docker bridge, как в агенте
		"default via 10.0.0.1 dev ens3 proto dhcp src 10.0.0.5 metric 100\n":       "ens3",
		"default via 192.0.2.1 dev enp1s0 proto static onlink \n":                  "enp1s0",
		"default dev wg0 scope link \ndefault via 10.0.0.1 dev ens3 metric 200 \n": "wg0", // первый маршрут
	} {
		got, ok := defaultRouteDev(out)
		if !ok || got != want {
			t.Errorf("defaultRouteDev(%q) = %q, %v; want %q", out, got, ok, want)
		}
	}
}

func TestDefaultRouteDevRefusesToGuess(t *testing.T) {
	for _, out := range []string{"", "\n", "default via 10.0.0.1\n", "default via 10.0.0.1 dev"} {
		if got, ok := defaultRouteDev(out); ok {
			t.Errorf("defaultRouteDev(%q) = %q: маршрута нет — это отказ, а не угаданное имя", out, got)
		}
	}
}

// firstIPv4CIDR возвращает адрес интерфейса с префиксом для сравнения в wgPreApply.
func TestFirstIPv4CIDRKeepsInterfaceAddress(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}, // IPv6 пропускается
		&net.IPAddr{IP: net.IPv4(10, 9, 0, 1)},                              // не IPNet — пропускается
		&net.IPNet{IP: net.IPv4(10, 10, 0, 1), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.IPv4(10, 11, 0, 1), Mask: net.CIDRMask(24, 32)}, // второй — не берётся
	}
	if got := firstIPv4CIDR(addrs); got != "10.10.0.1/24" {
		t.Errorf("firstIPv4CIDR = %q, want 10.10.0.1/24", got)
	}
	if got := firstIPv4CIDR(addrs[:2]); got != "" {
		t.Errorf("без IPv4 вернул %q, want пусто — «интерфейс есть, адреса нет»", got)
	}
}

func TestInterfaceLookup(t *testing.T) {
	const missing = "no-such-iface0"
	if InterfaceExists(missing) || InterfaceUp(missing) {
		t.Errorf("%s найден — проверка существования ничего не проверяет", missing)
	}
	if _, err := InterfaceIPv4CIDR(missing); err == nil {
		t.Errorf("InterfaceIPv4CIDR(%s) без ошибки: первый синк перестанет отличаться от «адреса нет»", missing)
	}

	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("на машине нет интерфейсов для проверки положительного случая")
	}
	if !InterfaceExists(ifaces[0].Name) {
		t.Errorf("InterfaceExists(%q) = false для существующего интерфейса", ifaces[0].Name)
	}
}
