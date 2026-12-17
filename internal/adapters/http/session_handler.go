package httpadapter

import (
	"context"
	"net/http"
)

// SessionHandler checks the session identified by the access_token cookie.
type SessionHandler struct {
	checkSession func(ctx context.Context, token string) (bool, error)
}

// NewSessionHandler returns a handler that passes access tokens to checkSession.
func NewSessionHandler(
	checkSession func(context.Context, string) (bool, error),
) *SessionHandler {
	return &SessionHandler{
		checkSession: checkSession,
	}
}

// GetSession responds with 200 for an active session, 401 for a missing token
// or invalid session, and 500 if the session check fails with an error.
func (h *SessionHandler) GetSession(
	w http.ResponseWriter,
	r *http.Request,
) {
	cookie, err := r.Cookie("access_token")

	if err != nil || cookie.Value == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	sessionExists, err := h.checkSession(r.Context(), cookie.Value)

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if !sessionExists {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	w.WriteHeader(http.StatusOK)
}
