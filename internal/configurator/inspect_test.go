package configurator

import (
	"slices"
	"testing"
)

// Тесты используют полные шаблоны конфигураций, чтобы согласовать регулярные выражения
// inspect.go с фактическим форматом портов.

func TestSocks5PortReadsRenderedConfig(t *testing.T) {
	cfg, err := RenderSocks5Config(Socks5SyncRequest{
		Port:  10808,
		Users: []Socks5User{{Username: "u1", Password: "Abcdefgh12345678"}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if got := Socks5Port(cfg); got != 10808 {
		t.Errorf("Socks5Port = %d, want 10808", got)
	}
}

func TestMTProxyPortAndDomainReadRenderedConfig(t *testing.T) {
	cfg, err := RenderMTProxyConfig(MTProxySyncRequest{
		Port:      8443,
		TLSDomain: "www.example.com",
		Users:     []MTProxyUser{{ID: "user_1", Secret: "00112233445566778899aabbccddeeff"}},
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	// В telemt.toml есть и другие порты (metrics_port, API на 9091): брать надо порт [server].
	if got := MTProxyPort(cfg); got != 8443 {
		t.Errorf("MTProxyPort = %d, want 8443", got)
	}
	if got := MTProxyTLSDomain(cfg); got != "www.example.com" {
		t.Errorf("MTProxyTLSDomain = %q, want www.example.com", got)
	}
}

// TestServicePortsFollowRenderedConfigs — по этим портам фаервол решает, что открыть
// снаружи. Ошибка здесь — не ноль в метриках, а молча закрытый порт работающего
// сервиса, поэтому проверка тоже идёт по настоящим рендерам и нестандартным портам.
func TestServicePortsFollowRenderedConfigs(t *testing.T) {
	wg, err := RenderWGConfig(WGSyncRequest{
		Service: "wireguard", Interface: "wg0", Address: "10.10.0.1/24", ListenPort: 41820, PrivateKey: privKey,
	})
	if err != nil {
		t.Fatalf("render wg: %v", err)
	}
	awg, err := RenderWGConfig(WGSyncRequest{
		Service: "amnezia_wg", Interface: "awg0", Address: "10.11.0.1/24", ListenPort: 41821,
		PrivateKey: privKey, AwgParams: awg31(),
	})
	if err != nil {
		t.Fatalf("render awg: %v", err)
	}
	socks, err := RenderSocks5Config(Socks5SyncRequest{Port: 10808})
	if err != nil {
		t.Fatalf("render socks: %v", err)
	}
	mt, err := RenderMTProxyConfig(MTProxySyncRequest{Port: 8443, TLSDomain: "www.example.com"})
	if err != nil {
		t.Fatalf("render mtproxy: %v", err)
	}

	files := map[string][]byte{
		VPNInterfaces[0].ConfigPath(): wg,
		VPNInterfaces[1].ConfigPath(): awg,
		Socks5ConfigPath:              socks,
		MTProxyConfigPath:             mt,
	}
	got := servicePorts(func(path string) []byte { return files[path] })
	want := []ServicePort{
		{"wireguard", "udp", 41820}, {"amnezia_wg", "udp", 41821},
		{"socks5", "tcp", 10808}, {"mtproxy", "tcp", 8443},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("servicePorts = %v\nwant           %v", got, want)
	}

	// Выключенный сервис — пустой конфиг (так его оставляет /services/disable) — порта не
	// получает. Оставляем только AWG: ровно тот случай, ради которого это сделано.
	for path := range files {
		if path != VPNInterfaces[1].ConfigPath() {
			files[path] = []byte{}
		}
	}
	if got := servicePorts(func(path string) []byte { return files[path] }); !slices.Equal(got, want[1:2]) {
		t.Errorf("только AWG: servicePorts = %v, want %v", got, want[1:2])
	}
}

// TestServicePortFallsBackToStandard — конфиг есть, а порт не разобрался: берётся
// стандартный внутренний порт, а не «сервиса нет». Закрыть порт работающему сервису
// хуже, чем оставить открытым порт выключенного.
func TestServicePortFallsBackToStandard(t *testing.T) {
	got := servicePorts(func(path string) []byte {
		if path == VPNInterfaces[0].ConfigPath() {
			return []byte("[Interface]\n# ListenPort потерян\n")
		}
		return nil
	})
	want := []ServicePort{{"wireguard", "udp", 51820}}
	if !slices.Equal(got, want) {
		t.Errorf("servicePorts = %v, want %v", got, want)
	}
}

func TestPortsFallBackOnColdStart(t *testing.T) {
	// Холодный старт: конфиг ещё не записан, и это штатное состояние, а не ошибка.
	if got := Socks5Port(nil); got != DefaultSocks5Port {
		t.Errorf("Socks5Port(nil) = %d, want %d", got, DefaultSocks5Port)
	}
	if got := MTProxyPort(nil); got != DefaultMTProxyPort {
		t.Errorf("MTProxyPort(nil) = %d, want %d", got, DefaultMTProxyPort)
	}
	if got := MTProxyTLSDomain(nil); got != "" {
		t.Errorf("MTProxyTLSDomain(nil) = %q, want пусто", got)
	}
}
