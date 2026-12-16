package api

import (
	"bytes"
	"fmt"
	"net/http"
	"os/exec"
	"strings"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/netutils"
)

func (s *Server) wgSyncSpec() syncSpec[configurator.WGSyncRequest] {
	return syncSpec[configurator.WGSyncRequest]{
		decode:  configurator.DecodeWGSyncRequest,
		lockKey: func(req configurator.WGSyncRequest) string { return req.Interface },
		cfgPath: func(req configurator.WGSyncRequest) string {
			vpn, _ := configurator.VPNByService(req.Service)
			return vpn.ConfigPath()
		},
		render:   configurator.RenderWGConfig,
		preApply: wgPreApply,
		apply: func(req configurator.WGSyncRequest, _, _ []byte) error {
			vpn, _ := configurator.VPNByService(req.Service)
			return applyWGConfig(vpn)
		},
	}
}

// wgPreApply отвергает смену Address работающего интерфейса: syncconf изменяет
// пиров, ListenPort и PrivateKey, а адрес задаётся через wg-quick и требует down/up.
func wgPreApply(req configurator.WGSyncRequest) *apiErr {
	vpn, ok := configurator.VPNByService(req.Service)
	if !ok {
		return errf(http.StatusInternalServerError, "unknown service %q passed the decoder", req.Service)
	}

	cur, err := netutils.InterfaceIPv4CIDR(vpn.Interface)
	if err != nil || cur == "" {
		return nil // интерфейса ещё нет — это первый синк, менять нечего
	}
	if netutils.SameCIDR(cur, req.Address) {
		return nil
	}
	return errf(http.StatusConflict,
		"cannot change %s address from %s to %s via syncconf: that needs %s down/up, "+
			"which drops every active session. Recreate the interface explicitly if this is intended.",
		vpn.Interface, cur, req.Address, vpn.QuickTool())
}

// applyWGConfig поднимает отсутствующий интерфейс через wg-quick, а работающий
// синхронизирует через syncconf. Вывод wg-quick strip передаётся в syncconf через stdin.
func applyWGConfig(vpn configurator.VPNInterface) error {
	if !netutils.InterfaceExists(vpn.Interface) {
		// Первый sync или пересозданный контейнер — поднимаем целиком.
		out, err := exec.Command(vpn.QuickTool(), "up", vpn.Interface).CombinedOutput()
		if err != nil {
			return fmt.Errorf("failed to apply config: %s up: %v (%s)",
				vpn.QuickTool(), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if err := syncWGConf(vpn); err != nil {
		return fmt.Errorf("failed to apply config: %w", err)
	}
	return nil
}

func syncWGConf(vpn configurator.VPNInterface) error {
	strip := exec.Command(vpn.QuickTool(), "strip", vpn.ConfigPath())
	var stripErr bytes.Buffer
	strip.Stderr = &stripErr
	stripped, err := strip.Output()
	if err != nil {
		return fmt.Errorf("%s strip: %v (%s)", vpn.QuickTool(), err, strings.TrimSpace(stripErr.String()))
	}

	sync := exec.Command(vpn.Tool, "syncconf", vpn.Interface, "/dev/stdin")
	sync.Stdin = bytes.NewReader(stripped)
	if out, err := sync.CombinedOutput(); err != nil {
		return fmt.Errorf("%s syncconf: %v (%s)", vpn.Tool, err, strings.TrimSpace(string(out)))
	}
	return nil
}
