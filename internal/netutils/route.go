package netutils

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

// GetDefaultWANInterface определяет интерфейс из default route и проверяет его наличие.
// Отсутствие маршрута или интерфейса возвращается как ошибка: подставлять предполагаемое
// имя для правил NAT нельзя.
func GetDefaultWANInterface() (string, error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", fmt.Errorf("ip route show default: %w", err)
	}

	dev, ok := defaultRouteDev(string(out))
	if !ok {
		return "", fmt.Errorf("no default route found (output: %q)", strings.TrimSpace(string(out)))
	}
	if _, err := net.InterfaceByName(dev); err != nil {
		return "", fmt.Errorf("default route points at %q, which does not exist: %w", dev, err)
	}
	return dev, nil
}

// defaultRouteDev достаёт интерфейс из вывода `ip route show default` — значение после
// первого "dev". Чистая функция, чтобы разбор держал тест (сам вызов ip есть только в
// Linux-контейнере): «маршрута нет» обязано быть отказом, а не тихим "eth0".
func defaultRouteDev(out string) (string, bool) {
	var prev string
	for part := range strings.FieldsSeq(out) { // Go 1.24
		if prev == "dev" {
			return part, true
		}
		prev = part
	}
	return "", false
}

// InterfaceExists проверяет наличие интерфейса через стандартную библиотеку,
// без запуска внешних сетевых утилит при каждом запросе метрик и диагностики.
func InterfaceExists(iface string) bool {
	_, err := net.InterfaceByName(iface)
	return err == nil
}

// InterfaceUp — интерфейс есть и поднят (флаг UP). Опущенный wg0 держит пиров, и
// `wg syncconf` на нём проходит, но трафик не ходит: для «сервис работает» одного
// существования мало.
func InterfaceUp(iface string) bool {
	ifi, err := net.InterfaceByName(iface)
	return err == nil && ifi.Flags&net.FlagUp != 0
}

// InterfaceIPv4CIDR возвращает первый IPv4-адрес интерфейса в виде "10.10.0.1/24".
// Пустая строка без ошибки — интерфейс есть, но адреса на нём нет.
// Ошибка — интерфейса нет, это нормальная ситуация первого синка.
func InterfaceIPv4CIDR(iface string) (string, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return "", err
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", err
	}
	return firstIPv4CIDR(addrs), nil
}

// firstIPv4CIDR — чистая часть InterfaceIPv4CIDR, чтобы формат держал тест. Нужен адрес
// интерфейса с длиной префикса ("10.10.0.1/24"), как его печатал `ip addr`, а не адрес
// сети: с ним сравнивает Address из синка wgPreApply.
func firstIPv4CIDR(addrs []net.Addr) string {
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, _ := ipn.Mask.Size()
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), ones).String()
	}
	return ""
}

// SameCIDR сравнивает два CIDR семантически (не строкой): "10.10.0.1/24" == "10.10.0.001/24".
// При неразборчивом вводе падает в строковое сравнение, чтобы не отвергать запрос из-за
// собственной неспособности распарсить.
func SameCIDR(a, b string) bool {
	pa, errA := netip.ParsePrefix(strings.TrimSpace(a))
	pb, errB := netip.ParsePrefix(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	return pa.Addr() == pb.Addr() && pa.Bits() == pb.Bits()
}
