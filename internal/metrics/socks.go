package metrics

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"os"
	"sync"
	"time"
)

type Socks5UserStat struct {
	RxBytes int64 `json:"rx_bytes"`
	TxBytes int64 `json:"tx_bytes"`
}

var (
	socksStatsMu sync.RWMutex
	socksStats   = make(map[string]*Socks5UserStat)
)

type proxyLogLine struct {
	Timestamp int64  `json:"timestamp"`
	User      string `json:"user"`
	Service   string `json:"service"`
	IP        string `json:"ip"`
	BytesIn   int64  `json:"bytes_in"`
	BytesOut  int64  `json:"bytes_out"`
}

// parseProxyLine разбирает JSON-строку, формат которой задаёт logformat в proxy.go.
// Строки с пустым user или user="-" не входят в статистику пользователей.
func parseProxyLine(line string) (proxyLogLine, bool) {
	var parsed proxyLogLine
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		return parsed, false
	}
	if parsed.User == "" || parsed.User == "-" {
		return parsed, false
	}
	return parsed, true
}

// accumulateLogLine прибавляет объёмы строки к статистике пользователя.
func accumulateLogLine(line string) {
	parsed, ok := parseProxyLine(line)
	if !ok {
		return
	}

	socksStatsMu.Lock()
	defer socksStatsMu.Unlock()

	userStat, exists := socksStats[parsed.User]
	if !exists {
		userStat = &Socks5UserStat{}
		socksStats[parsed.User] = userStat
	}
	// 3proxy отдаёт промежуточные объёмы по сессиям, поэтому их безопасно суммировать.
	userStat.RxBytes += parsed.BytesIn
	userStat.TxBytes += parsed.BytesOut
}

// GetSocks5Metrics возвращает снимок текущей статистики пользователей
func GetSocks5Metrics() map[string]Socks5UserStat {
	socksStatsMu.RLock()
	defer socksStatsMu.RUnlock()

	res := make(map[string]Socks5UserStat)
	for k, v := range socksStats {
		res[k] = *v
	}
	return res
}

// RetainSocks5Users оставляет в статистике только пользователи из актуального
// полного списка, переданного при socks5/sync.
func RetainSocks5Users(keep map[string]struct{}) {
	socksStatsMu.Lock()
	defer socksStatsMu.Unlock()

	for user := range socksStats {
		if _, ok := keep[user]; !ok {
			delete(socksStats, user)
		}
	}
}

// socksLogRotated получает путь переименованного лога от ротатора (см. cmd/main.go).
// Буферизованный и неблокирующий на отправке: ротатор держит opLock сервиса, и ждать
// на нём тейлера нельзя.
var socksLogRotated = make(chan string, 4)

// NotifySocksLogRotated передаёт путь переименованного лога, чтобы тейлер дочитал
// записи между последним проходом и rename до перехода к новому файлу.
func NotifySocksLogRotated(rotatedPath string) {
	select {
	case socksLogRotated <- rotatedPath:
	default:
		log.Printf("socks: очередь уведомлений о ротации полна, хвост %s потерян", rotatedPath)
	}
}

// InitSocksLogTailer запускает фоновый воркер чтения логов 3proxy
func InitSocksLogTailer() {
	go tail3ProxyLog(socksLogPath)
}

const socksLogPath = "/var/log/3proxy.log"

func tail3ProxyLog(filename string) {
	var offset int64

	for {
		offset = tailStep(filename, offset)
		time.Sleep(2 * time.Second)
	}
}

// tailStep — один проход тейлера. Если ротатор сообщил о переименовании, сначала
// дочитывается хвост старого файла с прежнего offset, и только потом новый — с нуля.
//
// Вынесено из бесконечного цикла, чтобы ротацию можно было проверить тестом: потеря
// хвоста выглядела бы просто как «трафика было меньше», и заметить её иначе нечем.
func tailStep(filename string, offset int64) int64 {
	select {
	case rotatedPath := <-socksLogRotated:
		consumeFrom(rotatedPath, offset)
		offset = 0
	default:
	}
	return consumeFrom(filename, offset)
}

// consumeFrom читает filename начиная с offset, отдаёт полные строки аккумулятору и
// возвращает новый offset. Неполная последняя строка не учитывается — её дочитает
// следующий проход, поэтому запись, разорванная на границе чтения, не теряется и не
// удваивается.
func consumeFrom(filename string, offset int64) int64 {
	file, err := os.Open(filename)
	if err != nil {
		return offset
	}
	defer file.Close()

	// Файл усечён или подменён мимо уведомления о ротации — начинаем заново.
	if stat, statErr := file.Stat(); statErr == nil && stat.Size() < offset {
		offset = 0
	}

	// Провал Seek нельзя игнорировать: чтение начнётся с нуля, и весь лог будет
	// прочитан повторно. Объёмы в логе 3proxy суммируются — они молча удвоятся.
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		log.Printf("socks: seek в %s на %d не удался: %v", filename, offset, err)
		return offset
	}

	reader := bufio.NewReader(file)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			break // io.EOF или ошибка чтения: хвост дочитаем в следующий проход
		}
		accumulateLogLine(line)
		offset += int64(len(line))
	}
	return offset
}
