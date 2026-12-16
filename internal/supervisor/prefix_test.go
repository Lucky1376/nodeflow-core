package supervisor

import (
	"bytes"
	"testing"
)

// Без build-тега, в отличие от supervisor_test.go: prefixWriter — чистый код, и проверять
// его можно и на Windows.

// TestPrefixWriterFlushKeepsLastLine проверяет вывод последней строки без '\n'.
func TestPrefixWriterFlushKeepsLastLine(t *testing.T) {
	var out bytes.Buffer
	w := &prefixWriter{prefix: "[mtproxy]", dst: &out}

	_, _ = w.Write([]byte("starting\nfatal: bad conf"))
	_, _ = w.Write([]byte("ig"))
	if got := out.String(); got != "[mtproxy] starting\n" {
		t.Fatalf("до Flush = %q: неполная строка должна оставаться в буфере", got)
	}

	w.Flush()
	want := "[mtproxy] starting\n[mtproxy] fatal: bad config\n"
	if got := out.String(); got != want {
		t.Fatalf("после Flush = %q, want %q", got, want)
	}

	w.Flush() // повторный Flush ничего не дублирует
	if got := out.String(); got != want {
		t.Errorf("повторный Flush дописал лишнее: %q", got)
	}
}
