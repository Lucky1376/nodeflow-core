package api

import (
	"fmt"
	"log"
	"os"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
)

func (s *Server) mtproxySyncSpec() syncSpec[configurator.MTProxySyncRequest] {
	return syncSpec[configurator.MTProxySyncRequest]{
		decode:  configurator.DecodeMTProxySyncRequest,
		lockKey: func(configurator.MTProxySyncRequest) string { return configurator.MTProxyProcess.Name },
		cfgPath: func(configurator.MTProxySyncRequest) string { return configurator.MTProxyConfigPath },
		render:  configurator.RenderMTProxyConfig,
		apply: func(_ configurator.MTProxySyncRequest, oldCfg, newCfg []byte) error {
			return s.applyMTProxy(oldCfg, newCfg)
		},
	}
}

// applyMTProxy сравнивает поля, требующие перезапуска telemt: port, tls_domain и
// tls_domains. Пользователи и ad_tag применяются file-watcher без остановки процесса.
// Сравнение и перезапуск выполняются под локом сервиса.
func (s *Server) applyMTProxy(oldCfg, newCfg []byte) error {
	spec := configurator.MTProxyProcess

	// telemt не создаёт tls_front_dir сам; без неё TLS front profile не сохраняется.
	if err := os.MkdirAll(configurator.MTProxyTLSFrontDir, 0700); err != nil {
		log.Printf("mtproxy: could not create %s: %v", configurator.MTProxyTLSFrontDir, err)
	}

	if !s.sup.IsRunning(spec.Name) {
		if err := s.sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
			return fmt.Errorf("failed to start telemt: %w", err)
		}
		return nil
	}

	if configurator.MTProxyRestartKey(oldCfg) == configurator.MTProxyRestartKey(newCfg) {
		return nil // меняются только пользователи и/или ad_tag — telemt применит сам
	}

	log.Println("mtproxy: restart-required field changed, restarting telemt to apply")
	_ = s.sup.Stop(spec.Name)
	if err := s.sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
		return fmt.Errorf("failed to start telemt: %w", err)
	}
	return nil
}
