package httpadapter

import (
	"context"
	"encoding/json"
	"net/http"
)

// SessionHandler checks the session identified by the access_token cookie.
type SessionHandler struct {
	checkSession func(ctx context.Context, token string) (string, error)
}

// NewSessionHandler returns a handler that passes access tokens to checkSession.
func NewSessionHandler(
	checkSession func(context.Context, string) (string, error),
) *SessionHandler {
	return &SessionHandler{
		checkSession: checkSession,
	}
}

// GetSession responds with the verified user ID for an active session, 401 for
// a missing token or invalid session, and 500 if the session check fails.
func (h *SessionHandler) GetSession(
	w http.ResponseWriter,
	r *http.Request,
) {
	cookie, err := r.Cookie("access_token")

	if err != nil || cookie.Value == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	userID, err := h.checkSession(r.Context(), cookie.Value)

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	if userID == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	response, err := json.Marshal(struct {
		UserID string `json:"userId"`
	}{
		UserID: userID,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(response); err != nil {
		return
	}
}
