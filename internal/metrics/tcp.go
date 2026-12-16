package metrics

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

// Значения поля st в /proc/net/tcp.
const (
	tcpStateEstablished = "01"
	tcpStateListen      = "0A"
)

// countEstablished разбирает содержимое /proc/net/tcp[6] и считает установленные
// соединения на локальном порту portHex. Разбор принимает io.Reader для тестирования.
//
// Формат строки:
//
//	sl  local_address rem_address st tx_queue rx_queue ...
//	 0: 00000000:0016 00000000:0000 0A 00000000:00000000 ...
//
// Поля 1 и 3 — локальный адрес (hex IP:hex порт) и состояние.
func countEstablished(r io.Reader, portHex string) (int, error) {
	scanner := bufio.NewScanner(r)
	scanner.Scan() // заголовок

	count := 0
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		if fields[3] != tcpStateEstablished {
			continue
		}
		// Адрес IPv4 — "00000000:0016", IPv6 — "0000...0000:0016": двоеточие одно в обоих.
		local := strings.Split(fields[1], ":")
		if len(local) == 2 && local[1] == portHex {
			count++
		}
	}

	// Без этой проверки оборванное чтение выглядит как «соединений меньше»: Scan() просто
	// вернёт false, цикл тихо закончится, и наверх уйдёт заниженное число. Ошибку счётчика
	// заметить нечем — она правдоподобна.
	return count, scanner.Err()
}

// CountEstablishedTCP считает установленные TCP-соединения на порту, читая ядро напрямую
// (/proc/net/tcp и tcp6) — без запуска ss.
//
// Возвращает и число, и ошибку: провал чтения нельзя молча выдавать за ноль соединений.
func CountEstablishedTCP(port int) (int, error) {
	portHex := fmt.Sprintf("%04X", port) // ядро хранит порт в HEX
	total := 0

	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		n, err := countInFile(name, portHex)
		if err != nil {
			// Отсутствие tcp6 — штатная ситуация (IPv6 отключён), это не ошибка.
			if os.IsNotExist(err) {
				continue
			}
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		total += n
	}
	return total, nil
}

func countInFile(name, portHex string) (int, error) {
	f, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	return countEstablished(f, portHex)
}

// CountEstablishedTCPOrZero — обёртка для мест, где метрика необязательна: ошибка
// логируется и превращается в 0, чтобы не ронять весь ответ /metrics из-за одного счётчика.
func CountEstablishedTCPOrZero(port int) int {
	n, err := CountEstablishedTCP(port)
	if err != nil {
		log.Printf("metrics: не удалось посчитать TCP-сессии на порту %d: %v", port, err)
		return 0
	}
	return n
}

// hasListener разбирает содержимое /proc/net/tcp[6] и отвечает, слушает ли кто-то portHex.
//
// Отдельно от countEstablished, потому что отвечает на другой вопрос: «процесс жив»
// (супервизор) и «процесс реально занял порт» — это не одно и то же. 3proxy и telemt
// умеют подняться и упасть на bind, оставив супервизору вид работающего сервиса на время
// до следующей проверки.
func hasListener(r io.Reader, portHex string) (bool, error) {
	scanner := bufio.NewScanner(r)
	scanner.Scan() // заголовок

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || fields[3] != tcpStateListen {
			continue
		}
		local := strings.Split(fields[1], ":")
		if len(local) == 2 && local[1] == portHex {
			return true, nil
		}
	}
	return false, scanner.Err()
}

// HasTCPListener сообщает, слушает ли что-нибудь указанный TCP-порт.
// Ошибку не глотает: «не смог проверить» и «не слушает» — разные ответы.
func HasTCPListener(port int) (bool, error) {
	portHex := fmt.Sprintf("%04X", port)

	for _, name := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue // IPv6 отключён — штатно
			}
			return false, fmt.Errorf("%s: %w", name, err)
		}
		found, err := hasListener(f, portHex)
		f.Close()
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}
