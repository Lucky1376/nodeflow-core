package configurator

import (
	"strings"
	"testing"
)

// Ключи ниже — реальные по форме (32 байта base64), но сгенерированы для тестов.
const (
	privKey = "AKGyNGL0kD/Nr4rMxIDwZ2fD/uxIe6bd1BvIzs6xVXQ="
	pubKey1 = "sGHrMf8nC8O3f4ziLM05wjgWGVoBgWfZm1UoLeycDkA="
	pubKey2 = "y6+1MVcwN3TxQR6z8k51udzJAbey7OwzXxuQpaAE5Ss="
)

func decodeWG(t *testing.T, body string) (WGSyncRequest, error) {
	t.Helper()
	return DecodeWGSyncRequest(strings.NewReader(body))
}

// Перевод строки не должен добавлять директивы в конфигурацию: 3proxy поддерживает
// директиву system, поэтому поля учётных данных строго валидируются.
func TestSocks5RejectsInjection(t *testing.T) {
	cases := map[string]string{
		"newline in password": `{"port":1080,"users":[{"username":"user_1","password":"x\nsystem /bin/sh -c id"}]}`,
		"newline in username": `{"port":1080,"users":[{"username":"u\nsystem id","password":"pw"}]}`,
		"space in password":   `{"port":1080,"users":[{"username":"user_1","password":"pw with space"}]}`,
		"crlf in password":    `{"port":1080,"users":[{"username":"user_1","password":"pw\r\nmaxconn 1"}]}`,
		"empty username":      `{"port":1080,"users":[{"username":"","password":"pw"}]}`,
		"empty password":      `{"port":1080,"users":[{"username":"user_1","password":""}]}`,
		"port out of range":   `{"port":70000,"users":[]}`,
		"unknown field":       `{"port":1080,"users":[],"exec":"id"}`,
		"duplicate username":  `{"port":1080,"users":[{"username":"user_1","password":"pw1"},{"username":"user_1","password":"pw2"}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeSocks5SyncRequest(strings.NewReader(body)); err == nil {
				t.Fatalf("expected rejection, got none")
			}
		})
	}
}

func TestSocks5AcceptsBotGeneratedShape(t *testing.T) {
	// Ровно то, что присылает Socks5Service.add_access: user_<id> + 16 alnum.
	body := `{"port":1080,"users":[{"username":"user_42","password":"Ab3xYz9QwErTy1Kp"}]}`
	req, err := DecodeSocks5SyncRequest(strings.NewReader(body))
	if err != nil {
		t.Fatalf("bot-shaped payload rejected: %v", err)
	}
	cfg, err := RenderSocks5Config(req)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(cfg)
	for _, want := range []string{
		"users user_42:CL:Ab3xYz9QwErTy1Kp",
		"socks -p1080 -46",
		"127.0.0.0/8",          // сети, а не одиночный 127.0.0.1
		"::1/128",              // IPv6 loopback закрыт
		"::ffff:127.0.0.0/104", // v4-mapped loopback закрыт
		"parent 1000 tls",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered config missing %q", want)
		}
	}
	// force переаутентифицирует активные сессии и применяет отзыв доступа при reload.
	if strings.Contains(s, "\nnoforce") {
		t.Error("noforce must not be present: it delays revocation without protecting bystanders")
	}
	// ACL-запреты обязаны идти ВЫШЕ 'allow * * * 443', иначе SSRF на внутренний_IP:443 пройдёт.
	if strings.Index(s, "deny * * 0.0.0.0/8") > strings.Index(s, "allow * * * 443") {
		t.Error("deny rules must precede the port-443 allow rule")
	}
}

func TestMTProxyRejectsInjection(t *testing.T) {
	cases := map[string]string{
		"quote in domain": `{"port":443,"tls_domain":"a\" \nport = 1","users":[]}`,
		"newline in id":   `{"port":443,"tls_domain":"www.ok.com","users":[{"id":"a\"\nx = \"y","secret":"00112233445566778899aabbccddeeff"}]}`,
		"short secret":    `{"port":443,"tls_domain":"www.ok.com","users":[{"id":"user_1","secret":"deadbeef"}]}`,
		"non-hex secret":  `{"port":443,"tls_domain":"www.ok.com","users":[{"id":"user_1","secret":"zz112233445566778899aabbccddeeff"}]}`,
		"bad ad_tag":      `{"port":443,"tls_domain":"www.ok.com","ad_tag":"nothex","users":[]}`,
		"ip as domain":    `{"port":443,"tls_domain":"1.2.3.4","users":[]}`,
		"single label":    `{"port":443,"tls_domain":"localhost","users":[]}`,
		"bad old domain":  `{"port":443,"tls_domain":"www.ok.com","tls_domains":["bad\"domain"],"users":[]}`,
		// Повтор ключа в [access.users] — невалидный TOML, telemt такой конфиг не примет.
		"duplicate id": `{"port":443,"tls_domain":"www.ok.com","users":[` +
			`{"id":"user_1","secret":"00112233445566778899aabbccddeeff"},` +
			`{"id":"user_1","secret":"ffeeddccbbaa99887766554433221100"}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeMTProxySyncRequest(strings.NewReader(body)); err == nil {
				t.Fatalf("expected rejection, got none")
			}
		})
	}
}

// inline_conntrack_control создаёт notrack без привязки к интерфейсу и мешает NAT
// для транзитного WG/AWG-трафика, поэтому в конфигурации telemt опция должна быть выключена.
func TestMTProxyDoesNotEnableInlineConntrackControl(t *testing.T) {
	cfg, err := RenderMTProxyConfig(MTProxySyncRequest{Port: 443, TLSDomain: "www.a.com",
		Users: []MTProxyUser{{ID: "user_1", Secret: "00112233445566778899aabbccddeeff"}}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	// Проверяем только директивы, исключая пояснительные комментарии шаблона.
	var found []string
	for _, line := range strings.Split(string(cfg), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "inline_conntrack_control") {
			continue
		}
		found = append(found, line)
	}

	if len(found) != 1 {
		t.Fatalf("ожидалась ровно одна строка настройки, найдено %d: %v", len(found), found)
	}
	if found[0] != "inline_conntrack_control = false" {
		t.Errorf("получено %q. Включённый inline_conntrack_control ломает NAT для клиентов "+
			"узла: telemt ставит незаквалифицированное 'tcp dport 443 notrack' в raw/prerouting", found[0])
	}
}

// TestMTProxyTemplateHardening проверяет запрет вывода секретов, сохранения клиентских
// IP, дополнительных listeners и неизвестных ключей конфигурации.
func TestMTProxyTemplateHardening(t *testing.T) {
	cfg, err := RenderMTProxyConfig(MTProxySyncRequest{Port: 443, TLSDomain: "www.a.com",
		Users: []MTProxyUser{{ID: "user_1", Secret: "00112233445566778899aabbccddeeff"}}})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	// Только строки настроек и заголовки секций: в комментариях рядом те же слова законны.
	section, settings := "", map[string]string{}
	for _, line := range strings.Split(string(cfg), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = line
		default:
			settings[section+" "+line] = line
		}
	}
	for _, want := range []string{
		"[general] config_strict = true", // переименованный ключ — отказ, а не пропуск
		"[general] beobachten = false",   // IP и JA3/JA4 клиентов на диск каждые 15 с
		"[general] disable_colors = true",
		"[general.links] show = []", // по умолчанию "*" — секреты всех пользователей в логе
	} {
		if _, ok := settings[want]; !ok {
			t.Errorf("в конфиге нет %q", want)
		}
	}
	for key := range settings {
		if strings.Contains(key, "metrics_port") || strings.Contains(key, "metrics_listen") {
			t.Errorf("включён Prometheus-экспортер (%q): агент его не читает, это лишний сокет", key)
		}
	}
}

// Restart-ключ включает port/tls_domain/tls_domains; users и ad_tag применяются
// через file-watcher без перезапуска.
func TestMTProxyRestartKey(t *testing.T) {
	base := MTProxySyncRequest{Port: 443, TLSDomain: "www.a.com",
		Users: []MTProxyUser{{ID: "user_1", Secret: "00112233445566778899aabbccddeeff"}}}
	render := func(r MTProxySyncRequest) []byte {
		b, err := RenderMTProxyConfig(r)
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return b
	}
	baseCfg := render(base)

	t.Run("users change does NOT force restart", func(t *testing.T) {
		v := base
		v.Users = append([]MTProxyUser{}, base.Users...)
		v.Users = append(v.Users, MTProxyUser{ID: "user_2", Secret: "ffeeddccbbaa99887766554433221100"})
		if MTProxyRestartKey(render(v)) != MTProxyRestartKey(baseCfg) {
			t.Error("adding a user must not change the restart key")
		}
	})
	t.Run("ad_tag change does NOT force restart", func(t *testing.T) {
		v := base
		v.AdTag = "aabbccddeeff00112233445566778899"
		if MTProxyRestartKey(render(v)) != MTProxyRestartKey(baseCfg) {
			t.Error("ad_tag is hot-reloadable; it must not change the restart key")
		}
	})
	t.Run("tls_domain change DOES force restart", func(t *testing.T) {
		v := base
		v.TLSDomain = "www.b.com"
		if MTProxyRestartKey(render(v)) == MTProxyRestartKey(baseCfg) {
			t.Error("tls_domain is not hot-reloadable; it must change the restart key")
		}
	})
	t.Run("tls_domains change DOES force restart", func(t *testing.T) {
		v := base
		v.TLSDomains = []string{"www.a.com"}
		if MTProxyRestartKey(render(v)) == MTProxyRestartKey(baseCfg) {
			t.Error("tls_domains must change the restart key")
		}
	})
	t.Run("port change DOES force restart", func(t *testing.T) {
		v := base
		v.Port = 8443
		if MTProxyRestartKey(render(v)) == MTProxyRestartKey(baseCfg) {
			t.Error("port must change the restart key")
		}
	})
	t.Run("tls_domains line does not leak into tls_domain field", func(t *testing.T) {
		v := base
		v.TLSDomains = []string{"www.old.com"}
		cfg := render(v)
		if !strings.Contains(string(cfg), `tls_domain = "www.a.com"`) {
			t.Error("current tls_domain missing")
		}
		if !strings.Contains(string(cfg), `tls_domains = ["www.old.com"]`) {
			t.Error("tls_domains line missing")
		}
	})
}

func TestWGValidation(t *testing.T) {
	ok := `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,` +
		`"private_key":"` + privKey + `","peers":[{"public_key":"` + pubKey1 + `","allowed_ips":"10.10.0.2/32"}]}`
	if _, err := decodeWG(t, ok); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}

	bad := map[string]string{
		"bad interface":  `{"service":"wireguard","interface":"eth0","address":"10.10.0.1/24","listen_port":51820,"private_key":"` + privKey + `","peers":[]}`,
		"missing key":    `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,"private_key":"","peers":[]}`,
		"key injection":  `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,"private_key":"x\nPostUp = id","peers":[]}`,
		"bad address":    `{"service":"wireguard","interface":"wg0","address":"not-a-cidr","listen_port":51820,"private_key":"` + privKey + `","peers":[]}`,
		"bad allowedips": `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,"private_key":"` + privKey + `","peers":[{"public_key":"` + pubKey1 + `","allowed_ips":"10.10.0.2"}]}`,
		"peer injection": `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,"private_key":"` + privKey + `","peers":[{"public_key":"` + pubKey1 + `","allowed_ips":"10.10.0.2/32\nPostUp = id"}]}`,
		"dup peer":       `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,"private_key":"` + privKey + `","peers":[{"public_key":"` + pubKey1 + `","allowed_ips":"10.10.0.2/32"},{"public_key":"` + pubKey1 + `","allowed_ips":"10.10.0.3/32"}]}`,
		"bad port":       `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":0,"private_key":"` + privKey + `","peers":[]}`,
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeWG(t, body); err == nil {
				t.Fatal("expected rejection, got none")
			}
		})
	}
}

// Серверная часть профиля AmneziaWG 3.1 с тестовым ключом заголовков.
func awg31() *AWGParams {
	return &AWGParams{
		S1: 129, S2: 121, S3: 22, S4: 22,
		H1: "1138515743-1158751338", H2: "1294426153-1299428969",
		H3: "1337975254-1404155023", H4: "1427118098-1456083010",
		HeaderProtectionKey: pubKey2, RandomTrailers: true, DisableCookies: true, ContentPadding: "0-24",
	}
}

func awgJSON(params string) string {
	return `{"service":"amnezia_wg","interface":"awg0","address":"10.11.0.1/24","listen_port":51821,` +
		`"private_key":"` + privKey + `","peers":[],"awg_params":{` + params + `}}`
}

const okAWG = `"s1":129,"s2":121,"s3":22,"s4":22,"h1":"1138515743-1158751338","h2":"1294426153-1299428969",` +
	`"h3":"1337975254-1404155023","h4":"1427118098-1456083010","header_protection_key":"` + pubKey2 + `",` +
	`"random_trailers":true,"disable_cookies":true,"content_padding":"0-24"`

func TestWGRenderShape(t *testing.T) {
	req := WGSyncRequest{
		Service: "amnezia_wg", Interface: "awg0", Address: "10.11.0.1/24", ListenPort: 51821,
		PrivateKey: privKey,
		Peers:      []WGPeer{{PublicKey: pubKey1, AllowedIPs: "10.11.0.2/32"}, {PublicKey: pubKey2, AllowedIPs: "10.11.0.3/32"}},
		AwgParams:  awg31(),
	}
	out, err := RenderWGConfig(req)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		"Address = 10.11.0.1/24", "ListenPort = 51821", "PrivateKey = " + privKey,
		"S1 = 129", "S3 = 22", "S4 = 22", "H1 = 1138515743-1158751338", "H4 = 1427118098-1456083010",
		"HeaderProtectionKey = " + pubKey2, "ContentPaddingAddition = 0-24",
		"PublicKey = " + pubKey1, "AllowedIPs = 10.11.0.3/32",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	// awg-tools 3.1 принимает логические значения как on/off/0/1, но не true/false.
	for _, want := range []string{"RandomTrailers = on", "DisableCookies = on"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q (booleans must render as on/off)", want)
		}
	}
	// Именно у параметров AWG: `SaveConfig = false` — опция wg-quick, `awg-quick strip`
	// вырезает её до setconf, она законна.
	for _, b := range []string{"RandomTrailers = true", "RandomTrailers = false", "DisableCookies = true", "DisableCookies = false"} {
		if strings.Contains(s, b) {
			t.Errorf("config contains %q: awg-tools rejects true/false", b)
		}
	}
	// Клиентские параметры 1.x/3.x серверу не рендерим: мусорные пакеты шлёт инициатор.
	for _, unwanted := range []string{"Jc =", "Jmin =", "Jmax =", "I1 ="} {
		if strings.Contains(s, unwanted) {
			t.Errorf("server config must not contain client-side %q", unwanted)
		}
	}
	if strings.Count(s, "[Peer]") != 2 {
		t.Errorf("expected 2 peers, got %d", strings.Count(s, "[Peer]"))
	}
	// Без AwgParams блок обфускации не должен появляться в обычном WG.
	plain := req
	plain.AwgParams = nil
	out2, _ := RenderWGConfig(plain)
	if strings.Contains(string(out2), "S1 =") || strings.Contains(string(out2), "HeaderProtectionKey") {
		t.Error("plain wireguard config must not contain AWG params")
	}
}

func TestAWG31Validation(t *testing.T) {
	if _, err := decodeWG(t, awgJSON(okAWG)); err != nil {
		t.Fatalf("valid AWG 3.1 payload rejected: %v", err)
	}
	// Одиночное значение H — допустимая форма диапазона.
	single := strings.Replace(okAWG, `"h1":"1138515743-1158751338"`, `"h1":"1138515743"`, 1)
	if _, err := decodeWG(t, awgJSON(single)); err != nil {
		t.Fatalf("single-value H rejected: %v", err)
	}

	swap := func(old, repl string) string { return awgJSON(strings.Replace(okAWG, old, repl, 1)) }
	bad := map[string]string{
		// S служит нонсом шифрования заголовков: меньше 12 upstream отвергает при применении.
		"s1 below 12":        swap(`"s1":129`, `"s1":11`),
		"s4 too large":       swap(`"s4":22`, `"s4":65`),
		"h overlap":          swap(`"h2":"1294426153-1299428969"`, `"h2":"1150000000-1299428969"`),
		"h reversed":         swap(`"h1":"1138515743-1158751338"`, `"h1":"1158751338-1138515743"`),
		"h wireguard types":  swap(`"h1":"1138515743-1158751338"`, `"h1":"1-4"`),
		"h above uint32":     swap(`"h4":"1427118098-1456083010"`, `"h4":"1427118098-4294967296"`),
		"h not a number":     swap(`"h3":"1337975254-1404155023"`, `"h3":"a-b"`),
		"h injection":        swap(`"h1":"1138515743-1158751338"`, `"h1":"5\nPostUp = id"`),
		"h old int form":     swap(`"h1":"1138515743-1158751338"`, `"h1":1138515743`),
		"bad hpk":            swap(`"header_protection_key":"`+pubKey2+`"`, `"header_protection_key":"short"`),
		"missing hpk":        swap(`,"header_protection_key":"`+pubKey2+`"`, ``),
		"padding injection":  swap(`"content_padding":"0-24"`, `"content_padding":"0-24\nPostUp = id"`),
		"padding too large":  swap(`"content_padding":"0-24"`, `"content_padding":"0-5000"`),
		"old 1.x junk field": swap(`"s1":129`, `"jc":4,"s1":129`),
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeWG(t, body); err == nil {
				t.Fatal("expected rejection, got none")
			}
		})
	}

	t.Run("awg0 without params", func(t *testing.T) {
		body := `{"service":"amnezia_wg","interface":"awg0","address":"10.11.0.1/24","listen_port":51821,` +
			`"private_key":"` + privKey + `","peers":[]}`
		if _, err := decodeWG(t, body); err == nil {
			t.Fatal("awg0 without awg_params must be rejected: it would come up as plain WireGuard")
		}
	})
	t.Run("wg0 with params", func(t *testing.T) {
		body := `{"service":"wireguard","interface":"wg0","address":"10.10.0.1/24","listen_port":51820,` +
			`"private_key":"` + privKey + `","peers":[],"awg_params":{` + okAWG + `}}`
		if _, err := decodeWG(t, body); err == nil {
			t.Fatal("awg_params on wg0 must be rejected")
		}
	})
}
