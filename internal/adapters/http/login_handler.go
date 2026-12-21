package httpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ai-review-platform/backend/internal/auth"
)

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// LoginHandler exposes login and refresh use cases over HTTP.
type LoginHandler struct {
	login                           func(context.Context, string, string, time.Duration, time.Duration) (auth.TokenPair, error)
	refresh                         func(context.Context, string, time.Duration, time.Duration) (auth.TokenPair, error)
	accessTokenTTL, refreshTokenTTL time.Duration
	cookieSecure                    bool
}

// NewLoginHandler creates a login and refresh handler.
func NewLoginHandler(
	login func(context.Context, string, string, time.Duration, time.Duration) (auth.TokenPair, error),
	refresh func(context.Context, string, time.Duration, time.Duration) (auth.TokenPair, error),
	access, refreshTTL time.Duration,
	secure bool,
) *LoginHandler {
	return &LoginHandler{login: login, refresh: refresh, accessTokenTTL: access, refreshTokenTTL: refreshTTL, cookieSecure: secure}
}

// Login authenticates credentials and sets authentication cookies.
func (h *LoginHandler) Login(w http.ResponseWriter, r *http.Request) {
	var q loginRequest
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Email == "" || q.Password == "" {
		writeAuthError(w, http.StatusBadRequest, "INVALID_REQUEST", "Некорректные данные для входа")
		return
	}
	result, err := h.login(r.Context(), q.Email, q.Password, h.accessTokenTTL, h.refreshTokenTTL)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidRequest):
			writeAuthError(w, http.StatusBadRequest, "INVALID_REQUEST", "Некорректные данные для входа")
		case errors.Is(err, auth.ErrInvalidCredentials):
			writeAuthError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Неверный email или пароль")
		case errors.Is(err, auth.ErrEmailNotVerified):
			writeAuthError(w, http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Подтвердите email перед входом")
		default:
			writeAuthError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера")
		}
		return
	}
	setAuthCookie(w, "access_token", result.AccessToken, h.accessTokenTTL, h.cookieSecure)
	setAuthCookie(w, "refresh_token", result.RefreshToken, h.refreshTokenTTL, h.cookieSecure)
	w.WriteHeader(http.StatusOK)
}

// Refresh rotates the refresh cookie and sets new authentication cookies.
func (h *LoginHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("refresh_token")
	if err != nil || c.Value == "" {
		writeAuthError(w, http.StatusUnauthorized, "REFRESH_TOKEN_MISSING", "Отсутствует refresh-токен")
		return
	}
	result, err := h.refresh(r.Context(), c.Value, h.accessTokenTTL, h.refreshTokenTTL)
	if err != nil {
		status, code, msg := http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера"
		switch {
		case errors.Is(err, auth.ErrRefreshTokenInvalid):
			status, code, msg = http.StatusUnauthorized, "REFRESH_TOKEN_INVALID", "Недействительный refresh-токен"
		case errors.Is(err, auth.ErrRefreshTokenExpired):
			status, code, msg = http.StatusUnauthorized, "REFRESH_TOKEN_EXPIRED", "Срок действия refresh-токена истёк"
		case errors.Is(err, auth.ErrSessionRevoked):
			status, code, msg = http.StatusUnauthorized, "SESSION_REVOKED", "Сессия отозвана"
		case errors.Is(err, auth.ErrSessionExpired):
			status, code, msg = http.StatusUnauthorized, "SESSION_EXPIRED", "Срок действия сессии истёк"
		}
		writeAuthError(w, status, code, msg)
		return
	}
	setAuthCookie(w, "access_token", result.AccessToken, h.accessTokenTTL, h.cookieSecure)
	setAuthCookie(w, "refresh_token", result.RefreshToken, h.refreshTokenTTL, h.cookieSecure)
	w.WriteHeader(http.StatusOK)
}
func setAuthCookie(w http.ResponseWriter, name, value string, maxAge time.Duration, secure bool) {
	path := "/api"
	if name == "refresh_token" {
		path = "/api/auth/refresh"
	}
	cookie := &http.Cookie{Name: name, Value: value, Path: path, MaxAge: int(maxAge.Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure} //nolint:gosec // Secure is explicit configuration.
	http.SetCookie(w, cookie)
}
func writeAuthError(w http.ResponseWriter, status int, code, userError string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		UserError string `json:"userError"`
	}{code, userError}); err != nil {
		return
	}
}
