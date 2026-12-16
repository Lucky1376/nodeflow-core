package metrics

import (
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

type MemInfo struct {
	TotalMB uint64  `json:"total_mb"`
	UsedMB  uint64  `json:"used_mb"`
	Percent float64 `json:"percent"`
}

type DiskInfo struct {
	TotalGB uint64  `json:"total_gb"`
	UsedGB  uint64  `json:"used_gb"`
	Percent float64 `json:"percent"`
}

type SystemInfo struct {
	UptimeSec      uint64   `json:"uptime_sec"`
	CPULoadPercent float64  `json:"cpu_load_percent"`
	Memory         MemInfo  `json:"memory"`
	Disk           DiskInfo `json:"disk"`
}

// GetSystemInfo собирает нативные метрики ОС без вызова bash
func GetSystemInfo() (SystemInfo, error) {
	var info SystemInfo

	// Uptime
	if hInfo, err := host.Info(); err == nil {
		info.UptimeSec = hInfo.Uptime
	}

	// CPU Load (0 дает мгновенный снимок)
	if cpuPercent, err := cpu.Percent(0, false); err == nil && len(cpuPercent) > 0 {
		info.CPULoadPercent = cpuPercent[0]
	}

	// ОЗУ
	if vMem, err := mem.VirtualMemory(); err == nil {
		info.Memory.TotalMB = vMem.Total / 1024 / 1024
		info.Memory.UsedMB = vMem.Used / 1024 / 1024
		info.Memory.Percent = vMem.UsedPercent
	}

	// Диск (Корень)
	if dInfo, err := disk.Usage("/"); err == nil {
		info.Disk.TotalGB = dInfo.Total / 1024 / 1024 / 1024
		info.Disk.UsedGB = dInfo.Used / 1024 / 1024 / 1024
		info.Disk.Percent = dInfo.UsedPercent
	}

	return info, nil
}
