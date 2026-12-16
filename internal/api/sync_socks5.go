package api

import (
	"fmt"
	"log"

	"github.com/Lucky1376/nodeflow-core/internal/configurator"
	"github.com/Lucky1376/nodeflow-core/internal/metrics"
)

func (s *Server) socks5SyncSpec() syncSpec[configurator.Socks5SyncRequest] {
	return syncSpec[configurator.Socks5SyncRequest]{
		decode:  configurator.DecodeSocks5SyncRequest,
		lockKey: func(configurator.Socks5SyncRequest) string { return configurator.Socks5Process.Name },
		cfgPath: func(configurator.Socks5SyncRequest) string { return configurator.Socks5ConfigPath },
		render:  configurator.RenderSocks5Config,
		apply: func(req configurator.Socks5SyncRequest, _, _ []byte) error {
			// Статистика живёт в памяти агента и ключуется по имени пользователя,
			// а присланный список — ровно те, кто сейчас имеет доступ. Отозванных
			// выбрасываем здесь: больше нигде узнать об их исчезновении нельзя.
			keep := make(map[string]struct{}, len(req.Users))
			for _, u := range req.Users {
				keep[u.Username] = struct{}{}
			}
			metrics.RetainSocks5Users(keep)

			return s.applySocks5()
		},
	}
}

// applySocks5 перечитывает конфигурацию через SIGUSR1. Режим force в 3proxy
// переаутентифицирует активные сессии и немедленно отзывает удалённых пользователей.
// Если reload завершился ошибкой, сервис перезапускается.
func (s *Server) applySocks5() error {
	spec := configurator.Socks5Process

	if !s.sup.IsRunning(spec.Name) {
		if err := s.sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
			return fmt.Errorf("failed to start 3proxy: %w", err)
		}
		return nil
	}

	err := s.sup.Reload(spec.Name)
	if err == nil {
		return nil
	}
	log.Printf("socks5 reload failed (%v), falling back to restart", err)

	_ = s.sup.Stop(spec.Name)
	if err := s.sup.Start(spec.Name, spec.Cmd, spec.Args); err != nil {
		return fmt.Errorf("failed to start 3proxy: %w", err)
	}
	return nil
}
