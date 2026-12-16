//go:build windows

package supervisor

import (
	"fmt"
	"os"
)

// reloadService — заглушка для Windows: SIGUSR1 там не поддерживается.
// Прод-сборка агента всегда GOOS=linux; этот файл нужен лишь чтобы проект
// собирался и проходил линт на Windows-машине разработчика.
func reloadService(_ *os.Process, name string) error {
	return fmt.Errorf("hot reload via SIGUSR1 is not supported on windows (service: %s)", name)
}

// termProcess — на Windows нет SIGTERM, остаётся Kill (как и в дефолте exec.CommandContext).
func termProcess(proc *os.Process) error {
	return proc.Kill()
}
