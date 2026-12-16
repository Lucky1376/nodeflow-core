package api

import (
	"net/http"
	"time"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
)

type ServiceMetrics struct {
	Status            string                             `json:"status"` // "running" | "stopped"
	ActiveConnections int                                `json:"active_connections,omitempty"`
	WGPeers           map[string]metrics.WGPeerStat      `json:"wg_peers,omitempty"`
	SocksUsers        map[string]metrics.Socks5UserStat  `json:"socks_users,omitempty"`
	MTProxyUsers      map[string]metrics.MTProxyUserStat `json:"mtproxy_users,omitempty"`
}

type NodeMetrics struct {
	Timestamp int64                     `json:"timestamp"`
	Services  map[string]ServiceMetrics `json:"services"`
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	resp := NodeMetrics{
		Timestamp: time.Now().Unix(),
		Services:  make(map[string]ServiceMetrics),
	}

	// Снимок «кто реально жив» берём под локом и сразу отпускаем его. Тяжёлый сбор
	// (чтение /proc, HTTP к telemt) идёт уже БЕЗ удержания лока супервизора, иначе
	// медленные метрики стопорят Start/Stop/sync.
	alive := s.sup.AliveServices()

	if alive[configurator.Socks5Process.Name] {
		resp.Services[configurator.Socks5Process.Name] = ServiceMetrics{
			Status:            "running",
			ActiveConnections: metrics.CountEstablishedTCPOrZero(configurator.LiveSocks5Port()),
			SocksUsers:        metrics.GetSocks5Metrics(),
		}
	}
	if alive[configurator.MTProxyProcess.Name] {
		resp.Services[configurator.MTProxyProcess.Name] = ServiceMetrics{
			Status:            "running",
			ActiveConnections: metrics.CountEstablishedTCPOrZero(configurator.LiveMTProxyPort()),
			MTProxyUsers:      metrics.GetMTProxyMetrics(),
		}
	}

	// Статус WG/AWG определяется по факту поднятого интерфейса, пиры — best-effort
	// (netlink, с фоллбэком на CLI-дамп для amneziawg).
	for _, vpn := range configurator.VPNInterfaces {
		if peers, up := metrics.GetVPNStats(vpn.Interface, vpn.Tool); up {
			resp.Services[vpn.Service] = ServiceMetrics{Status: "running", WGPeers: peers}
		}
	}

	writeJSON(w, resp)
}
