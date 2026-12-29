package configurator

import (
	"os"
	"path/filepath"
)

// ProcessSpec задаёт команду и конфигурацию управляемого процесса.
type ProcessSpec struct {
	Name string
	Cmd  string
	Args []string

	// ConfigPath дублирует Args[0] намеренно: пост-рестартное восстановление спрашивает
	// «есть ли непустой конфиг», и Args[0] для этого — договорённость, которую легко
	// нарушить, добавив процессу второй аргумент. Явное поле не паникует.
	ConfigPath string
}

var (
	Socks5Process = ProcessSpec{
		Name: "socks5", Cmd: "3proxy",
		Args: []string{Socks5ConfigPath}, ConfigPath: Socks5ConfigPath,
	}
	MTProxyProcess = ProcessSpec{
		Name: "mtproxy", Cmd: "/bin/telemt",
		Args: []string{MTProxyConfigPath}, ConfigPath: MTProxyConfigPath,
	}
)

// ManagedProcesses — всё, чем управляет супервизор. Единственный источник правды для
// /api/v1/services/{start,stop}: неизвестное имя отвергается по отсутствию в карте,
// а не по забытой ветке switch.
var ManagedProcesses = map[string]ProcessSpec{
	Socks5Process.Name:  Socks5Process,
	MTProxyProcess.Name: MTProxyProcess,
}

// ManagedNames возвращает имена управляемых сервисов (для текстов ошибок).
func ManagedNames() []string {
	return []string{Socks5Process.Name, MTProxyProcess.Name}
}

// ServiceNames — все сервисы узла, VPN и процессы (для /services/disable).
func ServiceNames() []string {
	names := make([]string, 0, len(VPNInterfaces)+2)
	for _, v := range VPNInterfaces {
		names = append(names, v.Service)
	}
	return append(names, ManagedNames()...)
}

// При ошибке чтения маркера не восстанавливаем доступ автоматически.
func Paused(path string) bool {
	_, err := os.Stat(path + ".paused")
	return !os.IsNotExist(err)
}

// ConfigPresent проверяет, нужно ли поднимать сервис после перезапуска.
func ConfigPresent(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Size() > 0 && !Paused(path)
}

// VPNInterface связывает имя сервиса, сетевой интерфейс, инструменты и пути.
// Таблица используется валидацией, метриками и восстановлением сервисов.
type VPNInterface struct {
	Service   string // "wireguard" | "amnezia_wg"
	Interface string // "wg0" | "awg0"
	Tool      string // "wg" | "awg"
	ConfigDir string

	// DefaultPort — UDP-порт внутри контейнера, на который публикует install-node.sh
	// (-p ВНЕШНИЙ:51820/udp). Запасной вариант, если ListenPort из конфига не разобрался.
	DefaultPort int
}

// ConfigPath — путь конфига интерфейса (/etc/wireguard/wg0.conf).
func (v VPNInterface) ConfigPath() string {
	return filepath.Join(v.ConfigDir, v.Interface+".conf")
}

// QuickTool — имя wg-quick/awg-quick.
func (v VPNInterface) QuickTool() string { return v.Tool + "-quick" }

var VPNInterfaces = []VPNInterface{
	{Service: "wireguard", Interface: "wg0", Tool: "wg", ConfigDir: "/etc/wireguard", DefaultPort: 51820},
	{Service: "amnezia_wg", Interface: "awg0", Tool: "awg", ConfigDir: "/etc/amnezia/amneziawg", DefaultPort: 51821},
}

// VPNByService возвращает раскладку по имени сервиса.
func VPNByService(service string) (VPNInterface, bool) {
	for _, v := range VPNInterfaces {
		if v.Service == service {
			return v, true
		}
	}
	return VPNInterface{}, false
}

// VPNByInterface возвращает раскладку по имени интерфейса.
func VPNByInterface(iface string) (VPNInterface, bool) {
	for _, v := range VPNInterfaces {
		if v.Interface == iface {
			return v, true
		}
	}
	return VPNInterface{}, false
}
