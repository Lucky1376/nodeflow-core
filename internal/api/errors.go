package api

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// writeJSONError сохраняет машиночитаемый формат ошибок и экранирует текст через json.Encoder.
func writeJSONError(w http.ResponseWriter, status int, format string, a ...any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf(format, a...)})
}

// writeJSON всегда выставляет Content-Type явно, чтобы хендлеры не зависели от middleware.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
