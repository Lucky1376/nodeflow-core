package configurator

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"text/template"
)

// ==========================================
// SOCKS5 (3proxy)
// ==========================================

type Socks5User struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type Socks5SyncRequest struct {
	Port  int          `json:"port"`
	Users []Socks5User `json:"users"`
}

// Значения подставляются в конфиг без экранирования, поэтому все поля обязаны пройти
// DecodeSocks5SyncRequest (см. validate.go). Рендер напрямую, минуя декодер, небезопасен.
const socks5TmplStr = `nserver 1.1.1.1
nserver 8.8.8.8
nscache 65536
timeouts 1 5 30 60 180 1800 15 60 15 5
# Лимит соединений согласован с ulimit nofile=65536 в deploy-скриптах.
maxconn 10000

# --- МОНИТОРИНГ И ЛОГИРОВАНИЕ ---
log /var/log/3proxy.log
# Обязательно удваиваем кавычки внутри строки, таково требование парсера 3proxy!
logformat "L{""timestamp"":%t,""user"":""%U"",""service"":""%N"",""ip"":""%C"",""bytes_in"":%I,""bytes_out"":%O}"
# Промежуточные записи содержат дельту с прошлого дампа: 3proxy сбрасывает счётчики
# внутри dolog(), поэтому metrics/socks.go суммирует bytes_in/bytes_out.
logdump 1048576 1048576

# --- 1. ЗАГРУЗКА БАЗЫ И АВТОРИЗАЦИЯ ---
{{range .Users}}
users {{.Username}}:CL:{{.Password}}
{{end}}
auth strong

# --- 2. ПРАВИЛА И ЛИМИТЫ (Индивидуально для каждого пользователя) ---
# Ограничение 25 Мбит/с (25000000 bps) и 60 одновременных коннектов
{{range .Users}}
bandlimin 25000000 {{.Username}} * * * *
bandlimout 25000000 {{.Username}} * * * *
connlim 60 0 {{.Username}} * * * *
{{end}}

# --- 3. БЕЗОПАСНОСТЬ ---
# ACL применяются сверху вниз: запреты частных и служебных сетей должны предшествовать allow.
deny * * 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.168.0.0/16,198.18.0.0/15,224.0.0.0/4,240.0.0.0/4
# Отдельные правила закрывают IPv6 и приватные IPv4-mapped IPv6-диапазоны.
deny * * ::/128,::1/128,64:ff9b::/96,fc00::/7,fe80::/10,ff00::/8
# Не запрещаем весь ::ffff:0:0/96, чтобы не затронуть обычный IPv4-трафик.
deny * * ::ffff:0.0.0.0/104,::ffff:10.0.0.0/104,::ffff:100.64.0.0/106,::ffff:127.0.0.0/104,::ffff:169.254.0.0/112,::ffff:172.16.0.0/108,::ffff:192.168.0.0/112

# --- 4. ОБХОД DPI (SNI Fragmentation) ---
# Соединения на порт 443 проходят через TLS parent для SNI-фрагментации.
# Этот тип parent требует 3proxy 0.9.5 или новее; версия закреплена в Dockerfile.
allow * * * 443
parent 1000 tls 0.0.0.0 0

# Разрешаем весь остальной (уже отфильтрованный) трафик
allow *

# --- 5. ЗАПУСК СЕРВИСА ---
# force переаутентифицирует активные сессии при reload: неизменённые учётные данные
# продолжают работать, а удалённый пользователь немедленно теряет доступ.
# TCP_NODELAY обязателен для корректной фрагментации пакетов модулем tls
socks -p{{.Port}} -46 -ocTCP_NODELAY -osTCP_NODELAY
flush
`

var parsedSocks5Tmpl = template.Must(template.New("socks5").Parse(socks5TmplStr))

func RenderSocks5Config(req Socks5SyncRequest) ([]byte, error) {
	var buf bytes.Buffer
	if err := parsedSocks5Tmpl.Execute(&buf, req); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ==========================================
// MTProxy (Telemt)
// ==========================================

type MTProxyUser struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
}

type MTProxySyncRequest struct {
	Port       int           `json:"port"`
	TLSDomain  string        `json:"tls_domain"`
	TLSDomains []string      `json:"tls_domains,omitempty"` // дополнительные домены маскировки
	AdTag      string        `json:"ad_tag,omitempty"`
	Users      []MTProxyUser `json:"users"`
}

var (
	reMTPort     = regexp.MustCompile(`(?m)^\s*port\s*=\s*(\d+)`)
	reTLSDomain  = regexp.MustCompile(`(?m)^\s*tls_domain\s*=\s*"([^"]*)"`)
	reTLSDomains = regexp.MustCompile(`(?m)^\s*tls_domains\s*=\s*(.+)$`)
)

// MTProxyRestartKey содержит только поля, которые telemt не применяет через file-watcher.
// reTLSDomain не совпадает с tls_domains благодаря обязательному знаку '='.
func MTProxyRestartKey(cfg []byte) string {
	field := func(re *regexp.Regexp) string {
		v, _ := firstSubmatch(re, cfg)
		return v
	}
	return field(reMTPort) + "\x00" + field(reTLSDomain) + "\x00" + field(reTLSDomains)
}

const mtproxyTmplStr = `[general]
# Неизвестные ключи запрещены, чтобы ошибка конфигурации останавливала запуск telemt.
config_strict = true
# Middle proxy скрывает адрес узла от конечного клиента.
use_middle_proxy = true
# Оптимизация памяти
crypto_pending_buffer = 262144
# RST вместо FIN для соединений, не прошедших рукопожатие (сканеры/DPI-зонды):
# мгновенно освобождает сокеты ядра, легитимные сессии закрываются штатно (FIN).
rst_on_close = "errors"
# Отключаем сохранение клиентских IP и TLS-отпечатков на диск.
beobachten = false
# Логи передаются в Docker без ANSI-последовательностей.
disable_colors = true

{{if .AdTag}}
# File-watcher применяет ad_tag к новым подключениям без перезапуска telemt.
ad_tag = "{{.AdTag}}"
{{end}}

[general.modes]
classic = false
secure = false
tls = true

# Не выводим tg://-ссылки с секретами пользователей в stdout и Docker logs.
[general.links]
show = []

[server]
port = {{.Port}}
# Глобальный лимит подключений. Защищает от исчерпания файловых дескрипторов (FD).
max_connections = 10000

# Отдельный Prometheus listener не нужен: метрики читаются через JSON API.

# API доступен только на 127.0.0.1 и не принимает подключения через другие loopback-адреса.
[server.api]
enabled = true
listen = "127.0.0.1:9091"
read_only = true
whitelist = ["127.0.0.1/32"]

# inline_conntrack_control добавляет notrack для TCP/443 без привязки к интерфейсу.
# Это затрагивает транзитный WG/AWG-трафик и мешает NAT masquerade, поэтому опция выключена.
[server.conntrack_control]
inline_conntrack_control = false

[censorship]
tls_domain = "{{.TLSDomain}}"
{{if .TLSDomainsLine}}{{.TLSDomainsLine}}
{{end}}unknown_sni_action = "reject_handshake"
tls_emulation = true
tls_front_dir = "` + MTProxyTLSFrontDir + `"

[access]
# Ограничение числа уникальных клиентских IP для одного секрета.
user_max_unique_ips_global_each = 8

[access.users]
{{range .Users}}
"{{.ID}}" = "{{.Secret}}"
{{end}}
`

var parsedMTProxyTmpl = template.Must(template.New("mtproxy").Parse(mtproxyTmplStr))

func RenderMTProxyConfig(req MTProxySyncRequest) ([]byte, error) {
	// Предвычисляем строку tls_domains, чтобы не воевать с whitespace-триммингом шаблона.
	tlsDomainsLine := ""
	if len(req.TLSDomains) > 0 {
		quoted := make([]string, len(req.TLSDomains))
		for i, d := range req.TLSDomains {
			quoted[i] = fmt.Sprintf("%q", d)
		}
		tlsDomainsLine = "tls_domains = [" + strings.Join(quoted, ", ") + "]"
	}
	data := struct {
		MTProxySyncRequest
		TLSDomainsLine string
	}{req, tlsDomainsLine}

	var buf bytes.Buffer
	if err := parsedMTProxyTmpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
