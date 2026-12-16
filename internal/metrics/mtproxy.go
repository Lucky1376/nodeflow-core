package metrics

import (
	"encoding/json"
	"net/http"
	"time"
)

type MTProxyUserStat struct {
	TotalBytes int64 `json:"total_bytes"`
	IsOnline   bool  `json:"is_online"`
}

// Структура, соответствующая реальному ответу telemt
type TelemtUser struct {
	Username           string `json:"username"`
	TotalOctets        int64  `json:"total_octets"`
	CurrentConnections int    `json:"current_connections"`
}

type TelemtAPIResponse struct {
	Ok   bool         `json:"ok"`
	Data []TelemtUser `json:"data"`
}

// GetMTProxyMetrics опрашивает локальный API telemt (порт 9091)
func GetMTProxyMetrics() map[string]MTProxyUserStat {
	// Инициализируем пустую мапу, чтобы в JSON никогда не попадал null
	stats := make(map[string]MTProxyUserStat)

	client := &http.Client{
		Timeout: 2 * time.Second,
	}

	resp, err := client.Get("http://127.0.0.1:9091/v1/users")
	if err != nil {
		return stats
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return stats
	}

	var apiResp TelemtAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return stats
	}

	for _, u := range apiResp.Data {
		stats[u.Username] = MTProxyUserStat{
			TotalBytes: u.TotalOctets,
			IsOnline:   u.CurrentConnections > 0,
		}
	}

	return stats
}
