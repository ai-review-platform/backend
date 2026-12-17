// Package httpadapter exposes session checks over HTTP.
package httpadapter

import "net/http"

// NewRouter routes GET requests for /api/auth/session to handler.
func NewRouter(handler *SessionHandler) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/auth/session", handler.GetSession)

	return mux
}
