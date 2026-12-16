package firewall

import (
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/Lucky1376/nodeflow-core/internal/netutils"
)

const (
	TableName        = "nodeflow"
	ChainInput       = "input"
	ChainForward     = "forward"
	ChainPostrouting = "postrouting"

	// Порты включённых сервисов, открытые со стороны WAN (см. SetServicePorts).
	SetServiceTCP = "svc_tcp"
	SetServiceUDP = "svc_udp"
)

// CheckNATStatus проверяет masquerade в цепочке postrouting. Ошибка запуска nft
// возвращается отдельно, чтобы диагностика отличала сбой проверки от отсутствия NAT.
func CheckNATStatus() (bool, error) {
	out, err := exec.Command("nft", "list", "chain", "inet", TableName, ChainPostrouting).CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("nft list chain failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	return strings.Contains(strings.ToLower(string(out)), "masquerade"), nil
}

// Init настраивает фаервол по принципу «только инет, без peer-to-peer и без доступа к хосту».
//
// apiPort — порт API агента внутри контейнера: со стороны WAN он открыт всегда, остальные
// порты — только у включённых сервисов (множества svc_tcp/svc_udp, их заполняет
// SetServicePorts). До первого SetServicePorts множества пусты, и снаружи открыт один API.
func Init(apiPort int) error {
	wanIface, err := netutils.GetDefaultWANInterface()
	if err != nil {
		return fmt.Errorf("cannot determine WAN interface: %w", err)
	}

	script := fmt.Sprintf(`
        add table inet %[1]s

        add set inet %[1]s %[6]s { type inet_service; }
        add set inet %[1]s %[7]s { type inet_service; }

        # ── INPUT: защита самого сервера от VPN ────────────────────────────────
        add chain inet %[1]s %[2]s { type filter hook input priority 0; policy accept; }
        flush chain inet %[1]s %[2]s

        # Возвратный трафик к серверу — всегда ок
        add rule inet %[1]s %[2]s ct state established,related accept

        # ── С WAN открыты только API агента и порты включённых сервисов ────────
        # Остальное отбрасывается молча, а не RST/ICMP: порт выключенного сервиса снаружи
        # неотличим от фильтруемого, и сканер не видит, что на узле было что-то ещё.
        add rule inet %[1]s %[2]s iifname "%[4]s" tcp dport %[8]d accept
        add rule inet %[1]s %[2]s iifname "%[4]s" tcp dport @%[6]s accept
        add rule inet %[1]s %[2]s iifname "%[4]s" udp dport @%[7]s accept
        add rule inet %[1]s %[2]s iifname "%[4]s" meta l4proto { tcp, udp } drop

        # Разрешаем только DNS на VPN-gateway (10.10.0.1 / 10.11.0.1)
        add rule inet %[1]s %[2]s iifname { "wg0", "awg0" } meta l4proto { tcp, udp } th dport 53 accept

        # Опционально: пинги на gateway (для отладки клиентами)
        add rule inet %[1]s %[2]s iifname { "wg0", "awg0" } icmp type echo-request accept
        add rule inet %[1]s %[2]s iifname { "wg0", "awg0" } icmpv6 type echo-request accept

        # Всё остальное со стороны VPN — наглухо. Сюда попадает 9090, SSH и пр.
        add rule inet %[1]s %[2]s iifname { "wg0", "awg0" } drop

        # ── FORWARD: peer-to-peer запрещён, локалки запрещены, инет разрешён ──
        add chain inet %[1]s %[3]s { type filter hook forward priority 0; policy accept; }
        flush chain inet %[1]s %[3]s

        # Сначала пропускаем уже установленные соединения
        add rule inet %[1]s %[3]s ct state established,related accept

        # Запрет клиент → клиент внутри одного WG-интерфейса
        add rule inet %[1]s %[3]s iifname "wg0"  oifname "wg0"  drop
        add rule inet %[1]s %[3]s iifname "awg0" oifname "awg0" drop

        # Запрет в RFC1918, link-local, CGNAT, loopback — не даём ходить в LAN хоста
        add rule inet %[1]s %[3]s iifname { "wg0", "awg0" } ip daddr { \
            10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, \
            100.64.0.0/10, 127.0.0.0/8 \
        } drop
        add rule inet %[1]s %[3]s iifname { "wg0", "awg0" } ip6 daddr { fc00::/7, fe80::/10, ::1/128 } drop

        # Разрешаем выход только через WAN
        add rule inet %[1]s %[3]s iifname { "wg0", "awg0" } oifname "%[4]s" accept

        # Дефолтный drop для VPN-форварда (на случай если WAN-rule не сработал)
        add rule inet %[1]s %[3]s iifname { "wg0", "awg0" } drop

        # ── NAT ───────────────────────────────────────────────────────────────
        add chain inet %[1]s %[5]s { type nat hook postrouting priority srcnat; policy accept; }
        flush chain inet %[1]s %[5]s
        add rule inet %[1]s %[5]s oifname "%[4]s" masquerade
    `, TableName, ChainInput, ChainForward, wanIface, ChainPostrouting, SetServiceTCP, SetServiceUDP, apiPort)

	if err := runNFT(script); err != nil {
		return fmt.Errorf("nftables init failed: %w", err)
	}
	return nil
}

// SetServicePorts заменяет набор портов, открытых со стороны WAN, одной транзакцией nft:
// снаружи не бывает момента, когда множества уже очищены, а новые порты ещё не добавлены.
func SetServicePorts(tcp, udp []int) error {
	if err := runNFT(servicePortsScript(tcp, udp)); err != nil {
		return fmt.Errorf("nftables service ports update failed: %w", err)
	}
	return nil
}

// servicePortsScript — чистая часть SetServicePorts, чтобы форму скрипта держал тест.
// Пустое множество nft в фигурных скобках не принимает, а повтор элемента в одной команде
// отвергает, поэтому порты дедуплицируются, а пустые наборы пропускаются.
func servicePortsScript(tcp, udp []int) string {
	var b strings.Builder
	for _, set := range []struct {
		name  string
		ports []int
	}{{SetServiceTCP, tcp}, {SetServiceUDP, udp}} {
		fmt.Fprintf(&b, "flush set inet %s %s\n", TableName, set.name)
		ports := slices.Sorted(slices.Values(set.ports))
		ports = slices.Compact(ports)
		if len(ports) == 0 {
			continue
		}
		elems := make([]string, len(ports))
		for i, p := range ports {
			elems[i] = strconv.Itoa(p)
		}
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", TableName, set.name, strings.Join(elems, ", "))
	}
	return b.String()
}

func runNFT(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}
