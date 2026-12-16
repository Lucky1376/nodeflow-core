package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// Строки взяты с живого узла (3proxy 0.9.5, Debian 12). Формат задаётся директивой
// logformat в internal/configurator/proxy.go, и тест держит их в согласии: разъедутся —
// разбор молча начнёт давать нули, а нулевой трафик выглядит правдоподобно.
const (
	lineAnonymous = `{"timestamp":1785477347,"user":"-","service":"SOCKS","ip":"103.74.106.89","bytes_in":0,"bytes_out":0}`
	lineUser      = `{"timestamp":1785477400,"user":"alice","service":"SOCKS","ip":"10.0.0.5","bytes_in":1024,"bytes_out":2048}`
)

func TestParseProxyLineReadsRealFormat(t *testing.T) {
	parsed, ok := parseProxyLine(lineUser)

	if !ok {
		t.Fatal("строка живого формата не разобрана — logformat разошёлся с парсером")
	}
	if parsed.User != "alice" {
		t.Errorf("user: got %q, want %q", parsed.User, "alice")
	}
	if parsed.BytesIn != 1024 || parsed.BytesOut != 2048 {
		t.Errorf("объёмы: got in=%d out=%d, want 1024/2048", parsed.BytesIn, parsed.BytesOut)
	}
}

func TestParseProxyLineSkipsUnauthenticated(t *testing.T) {
	// user = "-" это чужой стук в открытый порт. Учитывать его нельзя: в статистике
	// появился бы «пользователь» с трафиком всех переборщиков сразу.
	if _, ok := parseProxyLine(lineAnonymous); ok {
		t.Error("строка без пользователя попала в статистику")
	}
}

func TestParseProxyLineSkipsGarbage(t *testing.T) {
	for _, line := range []string{"", "не json", "{}", `{"user":""}`, `{"user":"x"`} {
		if _, ok := parseProxyLine(line); ok {
			t.Errorf("мусор принят за валидную строку: %q", line)
		}
	}
}

func TestAccumulateSumsPerUser(t *testing.T) {
	socksStatsMu.Lock()
	socksStats = make(map[string]*Socks5UserStat)
	socksStatsMu.Unlock()

	// 3proxy пишет промежуточные объёмы несколькими строками на сессию — они суммируются.
	accumulateLogLine(lineUser)
	accumulateLogLine(lineUser)
	accumulateLogLine(lineAnonymous)

	stats := GetSocks5Metrics()

	if len(stats) != 1 {
		t.Fatalf("пользователей в статистике: got %d, want 1 (аноним не считается)", len(stats))
	}
	if got := stats["alice"]; got.RxBytes != 2048 || got.TxBytes != 4096 {
		t.Errorf("накопление: got in=%d out=%d, want 2048/4096", got.RxBytes, got.TxBytes)
	}
}

func TestGetSocks5MetricsReturnsCopy(t *testing.T) {
	socksStatsMu.Lock()
	socksStats = map[string]*Socks5UserStat{"bob": {RxBytes: 10, TxBytes: 20}}
	socksStatsMu.Unlock()

	snapshot := GetSocks5Metrics()
	snapshot["bob"] = Socks5UserStat{RxBytes: 999}

	// Снимок обязан быть копией: иначе обработчик /metrics правил бы живую статистику,
	// которую параллельно дописывает фоновый воркер.
	if again := GetSocks5Metrics(); again["bob"].RxBytes != 10 {
		t.Errorf("снимок протёк в исходную статистику: got %d, want 10", again["bob"].RxBytes)
	}
}

// --- RetainSocks5Users ---

// TestRetainSocks5UsersDropsRevoked проверяет, что статистика содержит только
// пользователи из последнего полного запроса синхронизации.
func TestRetainSocks5UsersDropsRevoked(t *testing.T) {
	resetSocksStats(t, map[string]*Socks5UserStat{"alice": {RxBytes: 1}, "bob": {RxBytes: 2}})

	RetainSocks5Users(map[string]struct{}{"alice": {}})

	stats := GetSocks5Metrics()
	if _, ok := stats["bob"]; ok {
		t.Error("отозванный bob остался в статистике")
	}
	if stats["alice"].RxBytes != 1 {
		t.Errorf("у оставшегося alice потерялась статистика: %+v", stats["alice"])
	}
}

// --- чтение лога ---

func resetSocksStats(t *testing.T, m map[string]*Socks5UserStat) {
	t.Helper()
	socksStatsMu.Lock()
	socksStats = m
	socksStatsMu.Unlock()
	for { // канал уведомлений общий для пакета: тесты не должны видеть чужие
		select {
		case <-socksLogRotated:
		default:
			return
		}
	}
}

func userLine(user string, in int) string {
	return fmt.Sprintf(`{"timestamp":1,"user":%q,"service":"SOCKS","ip":"10.0.0.5","bytes_in":%d,"bytes_out":0}`, user, in) + "\n"
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, path, data string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

// TestConsumeFromLeavesPartialLineForNextPass — запись, разорванная на границе чтения,
// не теряется и не удваивается: неполную последнюю строку дочитывает следующий проход.
func TestConsumeFromLeavesPartialLineForNextPass(t *testing.T) {
	resetSocksStats(t, map[string]*Socks5UserStat{})
	path := filepath.Join(t.TempDir(), "3proxy.log")
	full, partial := userLine("alice", 100), userLine("alice", 10)
	writeFile(t, path, full+partial[:20])

	offset := consumeFrom(path, 0)
	if offset != int64(len(full)) {
		t.Fatalf("offset = %d, want %d: неполная строка учтена или потеряна", offset, len(full))
	}

	appendFile(t, path, partial[20:])
	consumeFrom(path, offset)

	if got := GetSocks5Metrics()["alice"].RxBytes; got != 110 {
		t.Errorf("RxBytes = %d, want 110", got)
	}
}

// TestConsumeFromRestartsOnTruncatedFile — файл усечён или подменён мимо уведомления о
// ротации: читаем с нуля, а не с позиции, которой в файле уже нет.
func TestConsumeFromRestartsOnTruncatedFile(t *testing.T) {
	resetSocksStats(t, map[string]*Socks5UserStat{})
	path := filepath.Join(t.TempDir(), "3proxy.log")
	line := userLine("alice", 7)
	writeFile(t, path, line)

	offset := consumeFrom(path, 1<<20)

	if offset != int64(len(line)) {
		t.Errorf("offset = %d, want %d", offset, len(line))
	}
	if got := GetSocks5Metrics()["alice"].RxBytes; got != 7 {
		t.Errorf("RxBytes = %d, want 7", got)
	}
}

// TestRotationTailIsNotLost — сценарий ротатора (cmd/main.go): тейлер прочитал часть лога,
// 3proxy дописал ещё строку, ротатор переименовал файл, после reload пошёл новый лог.
//
// После rename тейлер дочитывает старый файл с текущего offset, а затем начинает
// новый с нуля, даже если новый лог уже длиннее этого offset.
func TestRotationTailIsNotLost(t *testing.T) {
	resetSocksStats(t, map[string]*Socks5UserStat{})
	dir := t.TempDir()
	path, rotated := filepath.Join(dir, "3proxy.log"), filepath.Join(dir, "3proxy.log.old")

	writeFile(t, path, userLine("alice", 1))
	offset := tailStep(path, 0) // первая строка прочитана

	appendFile(t, path, userLine("alice", 20)) // дописано до ротации, ещё не прочитано
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, userLine("alice", 300)) // новый лог длиннее прежнего offset
	NotifySocksLogRotated(rotated)

	offset = tailStep(path, offset)

	if got := GetSocks5Metrics()["alice"].RxBytes; got != 321 {
		t.Errorf("RxBytes = %d, want 321: хвост старого лога потерян или прочитан дважды", got)
	}
	if want := int64(len(userLine("alice", 300))); offset != want {
		t.Errorf("offset = %d, want %d: новый файл должен читаться с нуля", offset, want)
	}
}
