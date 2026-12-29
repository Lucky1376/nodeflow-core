package configurator

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Общие пути используются HTTP-обработчиками, супервизором и восстановлением сервисов.
const (
	Socks5ConfigPath   = "/etc/3proxy/3proxy_socks.cfg"
	MTProxyConfigPath  = "/etc/telemt/telemt.toml"
	MTProxyTLSFrontDir = "/etc/telemt/tlsfront"
)

// Значения подставляются в конфигурации через text/template без экранирования.
// Строгая валидация исключает новые директивы через управляющие символы; это особенно
// важно для 3proxy, чья директива system запускает команды от имени процесса контейнера.
var (
	reSocksUser = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	// Печатаемый ASCII без пробела: 3proxy разбирает конфиг по словам, пробел разорвал бы поле.
	reSocksPass = regexp.MustCompile(`^[\x21-\x7e]{1,128}$`)
	reMTUser    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	reHex32     = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	// FQDN с буквенным TLD; IP-адреса не допускаются в качестве домена маскировки.
	// Go RE2 не умеет lookahead, поэтому общую длину проверяем отдельно (см. validDomain).
	reDomain = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)
	// WireGuard base64: 32 байта -> 43 символа + '='.
	reWGKey = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)
	// Диапазон AmneziaWG 3.x: "a-b" или "a". Только цифры — никаких пробелов и переводов строк.
	reUintRange = regexp.MustCompile(`^([0-9]{1,10})(?:-([0-9]{1,10}))?$`)
)

// parseUintRange разбирает "a-b"/"a" в границы uint32 (так их читает amneziawg-go).
func parseUintRange(s string) (lo, hi uint64, ok bool) {
	m := reUintRange.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, false
	}
	lo, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	hi = lo
	if m[2] != "" {
		if hi, err = strconv.ParseUint(m[2], 10, 32); err != nil {
			return 0, 0, false
		}
	}
	return lo, hi, lo <= hi
}

// validateAWGParams проверяет серверную часть профиля 3.1 до записи в конфиг. Ограничения
// повторяют те, что amneziawg-go проверяет сам при применении (S >= 12 при защите
// заголовков — S служит нонсом; H не пересекаются), но здесь ошибка внятная и конфиг
// не пишется. Иначе syncconf упал бы уже ПОСЛЕ записи файла, а mergeWithDevice в upstream
// успевает поменять H до проверки S — интерфейс остался бы в полуприменённом состоянии.
func validateAWGParams(p *AWGParams) error {
	for i, s := range []int{p.S1, p.S2, p.S3, p.S4} {
		if s < 12 || s > 1024 {
			return fmt.Errorf("awg_params.s%d=%d out of range 12..1024 (header protection needs >= 12)", i+1, s)
		}
	}
	// S4 добавляется к каждому пакету данных: большой паддинг — это и потеря полосы, и
	// пакеты сверх MTU пути, а фрагментация сама по себе выглядит подозрительно.
	if p.S4 > 64 {
		return fmt.Errorf("awg_params.s4=%d is too large for per-packet padding (max 64)", p.S4)
	}
	type span struct{ lo, hi uint64 }
	hs := make([]span, 4)
	for i, h := range []string{p.H1, p.H2, p.H3, p.H4} {
		lo, hi, ok := parseUintRange(h)
		if !ok || lo < 5 {
			// 1..4 — типы сообщений обычного WireGuard: совпадение выдаёт протокол.
			return fmt.Errorf("awg_params.h%d %q must be a range a-b (or a single value) within 5..4294967295", i+1, h)
		}
		hs[i] = span{lo, hi}
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			if hs[i].lo <= hs[j].hi && hs[j].lo <= hs[i].hi {
				return fmt.Errorf("awg_params.h%d and h%d overlap", i+1, j+1)
			}
		}
	}
	if !reWGKey.MatchString(p.HeaderProtectionKey) {
		return fmt.Errorf("awg_params.header_protection_key is missing or not a 32-byte base64 key")
	}
	if p.ContentPadding != "" {
		if _, hi, ok := parseUintRange(p.ContentPadding); !ok || hi > 1024 {
			return fmt.Errorf("awg_params.content_padding %q must be a range a-b within 0..1024", p.ContentPadding)
		}
	}
	return nil
}

func validPort(p int) bool { return p > 0 && p < 65536 }

func validDomain(d string) bool { return len(d) <= 253 && reDomain.MatchString(d) }

// decodeStrict отклоняет неизвестные поля, чтобы расхождение API-контракта
// возвращало HTTP 400 вместо частичного применения запроса.
func decodeStrict(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid or too large json: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("expected a single json object")
	}
	return nil
}

// --- WireGuard ---

func DecodeWGSyncRequest(r io.Reader) (WGSyncRequest, error) {
	var req WGSyncRequest
	if err := decodeStrict(r, &req); err != nil {
		return req, err
	}
	if _, ok := VPNByInterface(req.Interface); !ok {
		return req, fmt.Errorf("invalid interface name %q (only wg0 and awg0 allowed)", req.Interface)
	}
	// Пара service/interface проверяется до выбора пути и записи конфигурации.
	vpn, ok := VPNByService(req.Service)
	if !ok {
		return req, fmt.Errorf("unknown service %q (expected wireguard or amnezia_wg)", req.Service)
	}
	if req.Interface != vpn.Interface {
		return req, fmt.Errorf("service/interface mismatch: service %q requires interface %q, got %q",
			req.Service, vpn.Interface, req.Interface)
	}
	// awg0 без профиля 3.1 поднялся бы обычным WireGuard на порту AWG — молча и под чужим
	// именем. А параметры обфускации на wg0 означают перепутанный запрос.
	switch {
	case req.Interface == "awg0" && req.AwgParams == nil:
		return req, fmt.Errorf("awg0 requires awg_params (AmneziaWG 3.1 profile)")
	case req.Interface == "wg0" && req.AwgParams != nil:
		return req, fmt.Errorf("awg_params are not allowed for plain WireGuard wg0")
	case req.AwgParams != nil:
		if err := validateAWGParams(req.AwgParams); err != nil {
			return req, err
		}
	}
	if !reWGKey.MatchString(req.PrivateKey) {
		return req, fmt.Errorf("private_key is missing or not a valid 32-byte base64 WireGuard key")
	}
	if !validPort(req.ListenPort) {
		return req, fmt.Errorf("listen_port %d out of range", req.ListenPort)
	}
	if _, err := netip.ParsePrefix(req.Address); err != nil {
		return req, fmt.Errorf("address %q is not a valid CIDR: %w", req.Address, err)
	}
	seen := make(map[string]struct{}, len(req.Peers))
	for i, p := range req.Peers {
		if !reWGKey.MatchString(p.PublicKey) {
			return req, fmt.Errorf("peers[%d].public_key is not a valid WireGuard key", i)
		}
		if _, dup := seen[p.PublicKey]; dup {
			return req, fmt.Errorf("peers[%d].public_key is duplicated", i)
		}
		seen[p.PublicKey] = struct{}{}
		for _, cidr := range strings.Split(p.AllowedIPs, ",") {
			if _, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err != nil {
				return req, fmt.Errorf("peers[%d].allowed_ips %q is not a valid CIDR list", i, p.AllowedIPs)
			}
		}
	}
	return req, nil
}

// --- SOCKS5 ---

func DecodeSocks5SyncRequest(r io.Reader) (Socks5SyncRequest, error) {
	var req Socks5SyncRequest
	if err := decodeStrict(r, &req); err != nil {
		return req, err
	}
	if !validPort(req.Port) {
		return req, fmt.Errorf("port %d out of range", req.Port)
	}
	// Имя является ключом статистики, поэтому дубликаты смешивали бы трафик разных доступов.
	seen := make(map[string]struct{}, len(req.Users))
	for i, u := range req.Users {
		if !reSocksUser.MatchString(u.Username) {
			return req, fmt.Errorf("users[%d].username %q rejected: expected [A-Za-z0-9_.-], 1..64 chars", i, u.Username)
		}
		if !reSocksPass.MatchString(u.Password) {
			return req, fmt.Errorf("users[%d].password rejected: expected 1..128 printable ASCII without whitespace", i)
		}
		if _, dup := seen[u.Username]; dup {
			return req, fmt.Errorf("users[%d].username %q is duplicated", i, u.Username)
		}
		seen[u.Username] = struct{}{}
	}
	return req, nil
}

// --- MTProxy ---

func DecodeMTProxySyncRequest(r io.Reader) (MTProxySyncRequest, error) {
	var req MTProxySyncRequest
	if err := decodeStrict(r, &req); err != nil {
		return req, err
	}
	if !validPort(req.Port) {
		return req, fmt.Errorf("port %d out of range", req.Port)
	}
	if !validDomain(req.TLSDomain) {
		return req, fmt.Errorf("tls_domain %q is not a valid FQDN", req.TLSDomain)
	}
	for i, d := range req.TLSDomains {
		if !validDomain(d) {
			return req, fmt.Errorf("tls_domains[%d] %q is not a valid FQDN", i, d)
		}
	}
	if req.AdTag != "" && !reHex32.MatchString(req.AdTag) {
		return req, fmt.Errorf("ad_tag must be 32 hex chars or empty")
	}
	// id — ключ таблицы [access.users] в telemt.toml, а повтор ключа в TOML — синтаксическая
	// ошибка: агент записал бы конфиг, который telemt не примет ни на reload, ни на старте.
	seen := make(map[string]struct{}, len(req.Users))
	for i, u := range req.Users {
		if !reMTUser.MatchString(u.ID) {
			return req, fmt.Errorf("users[%d].id %q rejected: expected [A-Za-z0-9_.-], 1..64 chars", i, u.ID)
		}
		if !reHex32.MatchString(u.Secret) {
			return req, fmt.Errorf("users[%d].secret must be 32 hex chars", i)
		}
		if _, dup := seen[u.ID]; dup {
			return req, fmt.Errorf("users[%d].id %q is duplicated", i, u.ID)
		}
		seen[u.ID] = struct{}{}
	}
	return req, nil
}
