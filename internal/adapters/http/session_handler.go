package httpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ai-review-platform/backend/internal/auth"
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
		writeAuthError(w, http.StatusUnauthorized, "ACCESS_TOKEN_MISSING", "Отсутствует access-токен")
		return
	}

	userID, err := h.checkSession(r.Context(), cookie.Value)

	if err != nil {
		status, code, message := http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера"
		switch {
		case errors.Is(err, auth.ErrInvalidToken):
			status, code, message = http.StatusUnauthorized, "ACCESS_TOKEN_INVALID", "Недействительный access-токен"
		case errors.Is(err, auth.ErrExpiredToken):
			status, code, message = http.StatusUnauthorized, "ACCESS_TOKEN_EXPIRED", "Срок действия токена истёк"
		case errors.Is(err, auth.ErrSessionRevoked):
			status, code, message = http.StatusUnauthorized, "SESSION_REVOKED", "Сессия отозвана"
		case errors.Is(err, auth.ErrSessionExpired):
			status, code, message = http.StatusUnauthorized, "SESSION_EXPIRED", "Срок действия сессии истёк"
		}
		writeAuthError(w, status, code, message)
		return
	}

	if userID == "" {
		writeAuthError(w, http.StatusUnauthorized, "ACCESS_TOKEN_INVALID", "Недействительный access-токен")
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
