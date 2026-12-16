//go:build !windows

package supervisor

import (
	"fmt"
	"os"
	"syscall"
)

// reloadService шлёт SIGUSR1 процессу (UNIX). 3proxy по этому сигналу перечитывает
// конфиг. Поведение активных сессий зависит от глобальной директивы force/noforce:
//   - force (дефолт 3proxy, и именно он у нас): переаутентифицирует активные сессии.
//     Сессии посторонних юзеров при этом НЕ рвутся — их креды не изменились, — а сессия
//     отозванного обрывается сразу, то есть отзыв доступа применяется немедленно.
//   - noforce: изменения применяются только к новым соединениям, активные не трогаются.
//
// Шаблон configurator.socks5TmplStr использует force, чтобы отзыв доступа
// применялся без ожидания завершения активной сессии.
func reloadService(proc *os.Process, name string) error {
	if err := proc.Signal(syscall.SIGUSR1); err != nil {
		return fmt.Errorf("failed to signal %s: %w", name, err)
	}
	return nil
}

// termProcess просит процесс завершиться штатно.
// exec.CommandContext по умолчанию делает Process.Kill() (SIGKILL), то есть telemt и 3proxy
// не успевали закрыть соединения и сбросить буферы — а это штатный путь /system/restart
// и смены домена MTProxy. Используется как cmd.Cancel в связке с cmd.WaitDelay.
func termProcess(proc *os.Process) error {
	return proc.Signal(syscall.SIGTERM)
}
