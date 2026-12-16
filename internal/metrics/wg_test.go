package metrics

import (
	"strings"
	"testing"
)

// Строка интерфейса AmneziaWG 3.1 содержит 29 полей; строки пиров сохраняют формат TSV.
// Ключи и значения тестовые.
func awg31InterfaceLine() string {
	f := make([]string, 29)
	f[0], f[1], f[2] = "SERVER_PRIV=", "SERVER_PUB=", "35212"
	for i := 3; i < len(f); i++ {
		f[i] = "x"
	}
	return strings.Join(f, "\t")
}

func TestParseWGDumpAWG31(t *testing.T) {
	const now = int64(1_791_520_934)
	out := awg31InterfaceLine() + "\n" +
		// живой пир: хендшейк минуту назад
		"PEER_A=\t(none)\t203.0.113.7:3193\t10.31.0.2/32\t1791520874\t196687545\t2983330838\toff\n" +
		// ни разу не подключался
		"PEER_B=\t(none)\t(none)\t10.31.0.3/32\t0\t0\t0\toff\n"

	peers := parseWGDump(out, now)
	if len(peers) != 2 {
		t.Fatalf("want 2 peers (interface line must be skipped), got %d: %v", len(peers), peers)
	}
	a := peers["PEER_A="]
	if a.Endpoint != "203.0.113.7:3193" || a.AllowedIPs != "10.31.0.2/32" ||
		a.RxBytes != 196687545 || a.TxBytes != 2983330838 || !a.IsOnline {
		t.Errorf("peer A parsed wrong: %+v", a)
	}
	b := peers["PEER_B="]
	if b.Endpoint != "Не подключен" || b.IsOnline || b.LatestHandshake != 0 {
		t.Errorf("never-connected peer parsed wrong: %+v", b)
	}
}

func TestParseWGDumpStaleHandshakeIsOffline(t *testing.T) {
	out := awg31InterfaceLine() + "\n" +
		"PEER=\t(none)\t203.0.113.7:1\t10.31.0.2/32\t1000\t1\t2\toff\n"
	if parseWGDump(out, 1000+int64(wgOnlineWindow.Seconds())+1)["PEER="].IsOnline {
		t.Error("peer with a handshake older than the online window must be offline")
	}
}

func TestParseWGDumpEmpty(t *testing.T) {
	if n := len(parseWGDump("", 0)); n != 0 {
		t.Errorf("empty dump must give no peers, got %d", n)
	}
	if n := len(parseWGDump(awg31InterfaceLine(), 0)); n != 0 {
		t.Errorf("interface-only dump must give no peers, got %d", n)
	}
}
