package firewall

import "testing"

// Сам nft есть только в Linux-контейнере, поэтому тест держит форму скрипта: её ошибки
// nft отвергает целиком, и узел остался бы с прежним набором открытых портов.

func TestServicePortsScript(t *testing.T) {
	got := servicePortsScript([]int{443, 1080, 443}, []int{51821})
	want := "flush set inet nodeflow svc_tcp\n" +
		"add element inet nodeflow svc_tcp { 443, 1080 }\n" + // повтор 443 nft отверг бы
		"flush set inet nodeflow svc_udp\n" +
		"add element inet nodeflow svc_udp { 51821 }\n"
	if got != want {
		t.Errorf("script:\n%s\nwant:\n%s", got, want)
	}
}

// TestServicePortsScriptAllClosed — все сервисы выключены: множества только очищаются.
// Пустые скобки `{ }` nft не принимает, и такой скрипт не применился бы вовсе.
func TestServicePortsScriptAllClosed(t *testing.T) {
	got := servicePortsScript(nil, nil)
	want := "flush set inet nodeflow svc_tcp\nflush set inet nodeflow svc_udp\n"
	if got != want {
		t.Errorf("script:\n%s\nwant:\n%s", got, want)
	}
}
