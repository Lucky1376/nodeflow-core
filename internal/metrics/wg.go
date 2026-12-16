package metrics

import (
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"

	"github.com/Lucky1376/nodeflow-core/internal/netutils"
)

type WGPeerStat struct {
	Endpoint        string `json:"endpoint"`
	AllowedIPs      string `json:"allowed_ips"`
	LatestHandshake int64  `json:"latest_handshake"`
	RxBytes         int64  `json:"rx_bytes"`
	TxBytes         int64  `json:"tx_bytes"`
	IsOnline        bool   `json:"is_online"`
}

// Онлайн, если хендшейк был менее 3 минут назад
const wgOnlineWindow = 3 * time.Minute

// GetVPNStats возвращает статистику пиров и признак поднятого интерфейса.
// Статус определяется сетевым интерфейсом, а пиры читаются через Netlink с fallback
// на `<tool> show <iface> dump` для AmneziaWG и userspace-реализаций.
// tool принимает значения "wg" и "awg".
func GetVPNStats(iface, tool string) (map[string]WGPeerStat, bool) {
	if !netutils.InterfaceUp(iface) {
		return nil, false
	}
	// Быстрый путь: нативный netlink (kernel wg0 / стандартный userspace wg-go).
	if peers := GetWGMetricsNative(iface); peers != nil {
		return peers, true
	}
	// Фоллбэк: CLI-дамп (amneziawg-go и пр., что не видно через wgctrl).
	return getWGDump(iface, tool), true
}

// GetWGMetricsNative общается с WireGuard напрямую через Netlink (в ~100 раз
// быстрее вызова bash). Возвращает nil, если интерфейс не читается этим путём.
func GetWGMetricsNative(iface string) map[string]WGPeerStat {
	client, err := wgctrl.New()
	if err != nil {
		return nil
	}
	defer client.Close()

	device, err := client.Device(iface)
	if err != nil {
		return nil // Интерфейс опущен, не существует или не виден через netlink
	}

	peers := make(map[string]WGPeerStat)
	now := time.Now()
	for _, peer := range device.Peers {
		pubKey := peer.PublicKey.String()

		var allowed []string
		for _, ip := range peer.AllowedIPs {
			allowed = append(allowed, ip.String())
		}

		endpointStr := "Не подключен"
		if peer.Endpoint != nil {
			endpointStr = peer.Endpoint.String()
		}

		// Для пиров без handshake возвращаем 0, как и в CLI fallback.
		var handshake int64
		if !peer.LastHandshakeTime.IsZero() {
			handshake = peer.LastHandshakeTime.Unix()
		}

		peers[pubKey] = WGPeerStat{
			Endpoint:        endpointStr,
			AllowedIPs:      strings.Join(allowed, ", "),
			LatestHandshake: handshake,
			RxBytes:         peer.ReceiveBytes,
			TxBytes:         peer.TransmitBytes,
			IsOnline:        !peer.LastHandshakeTime.IsZero() && now.Sub(peer.LastHandshakeTime) < wgOnlineWindow,
		}
	}
	return peers
}

// getWGDump запускает `<tool> show <iface> dump` и отдаёт разбор parseWGDump.
func getWGDump(iface, tool string) map[string]WGPeerStat {
	out, err := exec.Command(tool, "show", iface, "dump").Output()
	if err != nil {
		return make(map[string]WGPeerStat)
	}
	return parseWGDump(string(out), time.Now().Unix())
}

// parseWGDump разбирает вывод `<tool> show <iface> dump`.
// Формат (TSV): первая строка — сам интерфейс, далее по строке на пира:
//
//	public_key  preshared_key  endpoint  allowed_ips  latest_handshake  rx  tx  keepalive
//
// Строка интерфейса пропускается: её состав зависит от версии протокола,
// а строки пиров содержат восемь полей в указанном выше порядке.
func parseWGDump(out string, now int64) map[string]WGPeerStat {
	peers := make(map[string]WGPeerStat)
	onlineSec := int64(wgOnlineWindow.Seconds())

	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, line := range lines {
		if i == 0 || line == "" {
			continue // первая строка — сам интерфейс
		}
		f := strings.Split(line, "\t")
		if len(f) < 7 {
			continue
		}

		endpoint := f[2]
		if endpoint == "(none)" || endpoint == "" {
			endpoint = "Не подключен"
		}
		hs, _ := strconv.ParseInt(f[4], 10, 64)
		rx, _ := strconv.ParseInt(f[5], 10, 64)
		tx, _ := strconv.ParseInt(f[6], 10, 64)

		peers[f[0]] = WGPeerStat{
			Endpoint:        endpoint,
			AllowedIPs:      f[3],
			LatestHandshake: hs,
			RxBytes:         rx,
			TxBytes:         tx,
			IsOnline:        hs > 0 && (now-hs) < onlineSec,
		}
	}
	return peers
}
