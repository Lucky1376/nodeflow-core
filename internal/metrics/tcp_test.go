package metrics

import (
	"fmt"
	"strings"
	"testing"
)

// Настоящий вывод /proc/net/tcp с Debian 12 тестового узла, дополненный строками
// в состоянии ESTABLISHED. Придуманный формат здесь бесполезен: смысл теста именно
// в том, что мы разбираем то, что реально отдаёт ядро.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 15691 1 0000000024aecbee 100 0 0 10 0
   1: 00000000:0438 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 116219 1 0000000078dbd836 100 0 0 10 0
   2: 00000000:2382 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 116889 1 000000004d27132c 100 0 0 10 0
   3: 0100007F:0438 0200007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 118001 1 00000000aabbccdd 100 0 0 10 0
   4: 0100007F:0438 0300007F:D432 01 00000000:00000000 00:00000000 00000000     0        0 118002 1 00000000aabbccde 100 0 0 10 0
   5: 0100007F:01BB 0400007F:D433 01 00000000:00000000 00:00000000 00000000     0        0 118003 1 00000000aabbccdf 100 0 0 10 0
`

// tcp6: адрес длиннее, но двоеточие по-прежнему одно — на этом держится разбор.
const procNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 15693 1 00000000198ad628 100 0 0 10 0
   1: 00000000000000000000000000000000:0438 00000000000000000000000001000000:D440 01 00000000:00000000 00:00000000 00000000     0        0 116220 1 00000000eb281586 100 0 0 10 0
`

func TestCountEstablishedCountsOnlyEstablished(t *testing.T) {
	// Порт 1080 = 0x0438. В фикстуре он встречается трижды: один LISTEN и два ESTABLISHED.
	got, err := countEstablished(strings.NewReader(procNetTCP), "0438")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if got != 2 {
		t.Errorf("ESTABLISHED на 1080: got %d, want 2 (LISTEN считать нельзя)", got)
	}
}

func TestCountEstablishedIgnoresOtherPorts(t *testing.T) {
	// 443 = 0x01BB, в фикстуре одно установленное соединение.
	got, err := countEstablished(strings.NewReader(procNetTCP), "01BB")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if got != 1 {
		t.Errorf("ESTABLISHED на 443: got %d, want 1", got)
	}
}

func TestCountEstablishedHandlesIPv6(t *testing.T) {
	got, err := countEstablished(strings.NewReader(procNetTCP6), "0438")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if got != 1 {
		t.Errorf("ESTABLISHED в tcp6: got %d, want 1", got)
	}
}

func TestCountEstablishedSkipsHeaderOnly(t *testing.T) {
	header := "  sl  local_address rem_address   st tx_queue rx_queue\n"
	got, err := countEstablished(strings.NewReader(header), "0438")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if got != 0 {
		t.Errorf("пустая таблица: got %d, want 0", got)
	}
}

func TestPortHexMatchesKernelFormat(t *testing.T) {
	// Ядро печатает порт четырьмя HEX-символами в верхнем регистре. Разойдись формат —
	// счётчик молча станет нулевым: строки просто перестанут совпадать.
	cases := map[int]string{1080: "0438", 443: "01BB", 22: "0016", 51820: "CA6C"}
	for port, want := range cases {
		if got := fmt.Sprintf("%04X", port); got != want {
			t.Errorf("порт %d: got %q, want %q", port, got, want)
		}
	}
}

// errReader обрывает чтение на середине — имитация сбоя ввода-вывода.
type errReader struct {
	data []byte
	pos  int
}

func (r *errReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, fmt.Errorf("устройство ввода-вывода отвалилось")
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestCountEstablishedReportsReadError(t *testing.T) {
	// Ради этого и заводился scanner.Err(): без него оборванное чтение возвращает
	// заниженный счётчик, неотличимый от «сессий стало меньше».
	r := &errReader{data: []byte(procNetTCP)}

	_, err := countEstablished(r, "0438")

	if err == nil {
		t.Fatal("ошибка чтения проглочена — счётчик уйдёт наверх заниженным и молча")
	}
}

// --- hasListener ---
//
// Отдельный вопрос от countEstablished: «процесс жив» (супервизор) и «процесс реально
// занял порт» — не одно и то же, и диагностика спрашивает именно второе.

func TestHasListenerFindsListenState(t *testing.T) {
	// 1080 = 0x0438, в фикстуре есть строка в состоянии 0A.
	got, err := hasListener(strings.NewReader(procNetTCP), "0438")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if !got {
		t.Error("LISTEN на 1080 не найден")
	}
}

func TestHasListenerIgnoresEstablishedOnly(t *testing.T) {
	// 443 = 0x01BB: в фикстуре только ESTABLISHED, слушателя нет.
	// Это и есть интересный случай: соединения на порт идут, а сервис уже упал.
	got, err := hasListener(strings.NewReader(procNetTCP), "01BB")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if got {
		t.Error("ESTABLISHED принят за LISTEN")
	}
}

func TestHasListenerHandlesIPv6(t *testing.T) {
	got, err := hasListener(strings.NewReader(procNetTCP6), "0016")
	if err != nil {
		t.Fatalf("неожиданная ошибка: %v", err)
	}
	if !got {
		t.Error("LISTEN в tcp6 не найден")
	}
}

func TestHasListenerReportsReadError(t *testing.T) {
	// Порта нет в фикстуре, поэтому разбор доходит до оборванного чтения.
	r := &errReader{data: []byte(procNetTCP)}

	_, err := hasListener(r, "FFFF")

	if err == nil {
		t.Fatal("оборванное чтение проглочено: «не смог проверить» станет неотличимо " +
			"от «никто не слушает», а это противоположные диагнозы")
	}
}
