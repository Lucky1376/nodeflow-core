package configurator

import (
	"bytes"
	"text/template"
)

// Модели запросов внешнего контроллера.

type WGPeer struct {
	PublicKey  string `json:"public_key"`
	AllowedIPs string `json:"allowed_ips"`
}

// AWGParams описывает серверную часть профиля AmneziaWG 3.1.
// Клиентские параметры Jc/Jmin/Jmax, I1–I5 и таймеры не входят в контракт;
// строгий декодер отклоняет их как неизвестные поля.
type AWGParams struct {
	S1 int `json:"s1"` // паддинг handshake init
	S2 int `json:"s2"` // паддинг handshake response
	S3 int `json:"s3"` // паддинг cookie reply
	S4 int `json:"s4"` // паддинг КАЖДОГО пакета данных — держать небольшим
	// H1–H4: диапазон "a-b" или одно число; типы сообщений берутся случайно из диапазона.
	H1 string `json:"h1"`
	H2 string `json:"h2"`
	H3 string `json:"h3"`
	H4 string `json:"h4"`
	// Ключ шифрования заголовков должен быть уникальным для узла и совпадать с клиентом.
	HeaderProtectionKey string `json:"header_protection_key"`
	RandomTrailers      bool   `json:"random_trailers"` // двусторонний: совпадает с клиентом
	DisableCookies      bool   `json:"disable_cookies"` // только сервер
	ContentPadding      string `json:"content_padding"` // диапазон "a-b"
}

type WGSyncRequest struct {
	Service    string     `json:"service"` // "wireguard" или "amnezia_wg"
	Interface  string     `json:"interface"`
	Address    string     `json:"address"` // e.g. "10.10.0.1/24"
	ListenPort int        `json:"listen_port"`
	PrivateKey string     `json:"private_key"`
	Peers      []WGPeer   `json:"peers"`
	AwgParams  *AWGParams `json:"awg_params,omitempty"`
}

// --- 2. Шаблон ---
//
// Все подставляемые значения обязаны пройти DecodeWGSyncRequest (ключи — base64 WireGuard,
// Address/AllowedIPs — валидный CIDR), иначе '\n' в значении добавит произвольную директиву.

const wgConfigTmpl = `[Interface]
Address = {{.Address}}
ListenPort = {{.ListenPort}}
PrivateKey = {{.PrivateKey}}
SaveConfig = false

{{if .AwgParams}}
# AmneziaWG 3.1. Логические значения — только on/off: парсер awg-tools 3.1 отвергает "true"
# ("Boolean value is neither on/off nor 0/1"), хотя UAPI amneziawg-go его понимает.
S1 = {{.AwgParams.S1}}
S2 = {{.AwgParams.S2}}
S3 = {{.AwgParams.S3}}
S4 = {{.AwgParams.S4}}
H1 = {{.AwgParams.H1}}
H2 = {{.AwgParams.H2}}
H3 = {{.AwgParams.H3}}
H4 = {{.AwgParams.H4}}
HeaderProtectionKey = {{.AwgParams.HeaderProtectionKey}}
RandomTrailers = {{if .AwgParams.RandomTrailers}}on{{else}}off{{end}}
DisableCookies = {{if .AwgParams.DisableCookies}}on{{else}}off{{end}}
{{if .AwgParams.ContentPadding}}ContentPaddingAddition = {{.AwgParams.ContentPadding}}
{{end}}{{end}}

# NAT и маршрутизация управляются централизованно через nftables агента

{{range .Peers}}
[Peer]
PublicKey = {{.PublicKey}}
AllowedIPs = {{.AllowedIPs}}
{{end}}
`

var parsedWgTmpl = template.Must(template.New("wg").Parse(wgConfigTmpl))

// --- 3. Функция рендеринга ---

func RenderWGConfig(req WGSyncRequest) ([]byte, error) {
	var buf bytes.Buffer
	if err := parsedWgTmpl.Execute(&buf, req); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
