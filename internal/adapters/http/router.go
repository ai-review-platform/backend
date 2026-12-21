// Package httpadapter exposes session checks over HTTP.
package httpadapter

import "net/http"

// NewRouter routes authentication endpoints.
func NewRouter(sessionHandler *SessionHandler, loginHandlers ...*LoginHandler) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/auth/session", sessionHandler.GetSession)
	if len(loginHandlers) > 0 && loginHandlers[0] != nil {
		mux.HandleFunc("POST /api/auth/login", loginHandlers[0].Login)
		mux.HandleFunc("POST /api/auth/refresh", loginHandlers[0].Refresh)
	}

	return mux
}
