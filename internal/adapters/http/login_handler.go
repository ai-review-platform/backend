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
	login                           func(context.Context, string, string, time.Duration, time.Duration) (auth.LoginResult, error)
	refresh                         func(context.Context, string, time.Duration, time.Duration) (auth.RefreshResult, error)
	accessTokenTTL, refreshTokenTTL time.Duration
	cookieSecure                    bool
}

// NewLoginHandler creates a login and refresh handler.
func NewLoginHandler(login func(context.Context, string, string, time.Duration, time.Duration) (auth.LoginResult, error), access, refresh time.Duration, secure bool) *LoginHandler {
	return &LoginHandler{login: login, accessTokenTTL: access, refreshTokenTTL: refresh, cookieSecure: secure}
}

// SetRefresh connects the refresh use case to the handler.
func (h *LoginHandler) SetRefresh(fn func(context.Context, string, time.Duration, time.Duration) (auth.RefreshResult, error)) {
	h.refresh = fn
}

// Login authenticates credentials and sets authentication cookies.
func (h *LoginHandler) Login(w http.ResponseWriter, r *http.Request) {
	var q loginRequest
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Email == "" || q.Password == "" {
		writeAuthError(w, 400, "INVALID_REQUEST", "Некорректные данные для входа")
		return
	}
	result, err := h.login(r.Context(), q.Email, q.Password, h.accessTokenTTL, h.refreshTokenTTL)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidRequest):
			writeAuthError(w, 400, "INVALID_REQUEST", "Некорректные данные для входа")
		case errors.Is(err, auth.ErrInvalidCredentials):
			writeAuthError(w, 401, "INVALID_CREDENTIALS", "Неверный email или пароль")
		case errors.Is(err, auth.ErrEmailNotVerified):
			writeAuthError(w, 403, "EMAIL_NOT_VERIFIED", "Подтвердите email перед входом")
		default:
			writeAuthError(w, 500, "INTERNAL_ERROR", "Внутренняя ошибка сервера")
		}
		return
	}
	setAuthCookie(w, "access_token", result.AccessToken, h.accessTokenTTL, h.cookieSecure)
	setAuthCookie(w, "refresh_token", result.RefreshToken, h.refreshTokenTTL, h.cookieSecure)
	w.WriteHeader(200)
}

// Refresh rotates the refresh cookie and sets new authentication cookies.
func (h *LoginHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("refresh_token")
	if err != nil || c.Value == "" {
		writeAuthError(w, 401, "REFRESH_TOKEN_MISSING", "Отсутствует refresh-токен")
		return
	}
	result, err := h.refresh(r.Context(), c.Value, h.accessTokenTTL, h.refreshTokenTTL)
	if err != nil {
		status, code, msg := 500, "INTERNAL_ERROR", "Внутренняя ошибка сервера"
		switch {
		case errors.Is(err, auth.ErrRefreshTokenInvalid):
			status, code, msg = 401, "REFRESH_TOKEN_INVALID", "Недействительный refresh-токен"
		case errors.Is(err, auth.ErrRefreshTokenExpired):
			status, code, msg = 401, "REFRESH_TOKEN_EXPIRED", "Срок действия refresh-токена истёк"
		case errors.Is(err, auth.ErrSessionRevoked):
			status, code, msg = 401, "SESSION_REVOKED", "Сессия отозвана"
		case errors.Is(err, auth.ErrSessionExpired):
			status, code, msg = 401, "SESSION_EXPIRED", "Срок действия сессии истёк"
		}
		writeAuthError(w, status, code, msg)
		return
	}
	setAuthCookie(w, "access_token", result.AccessToken, h.accessTokenTTL, h.cookieSecure)
	setAuthCookie(w, "refresh_token", result.RefreshToken, h.refreshTokenTTL, h.cookieSecure)
	w.WriteHeader(200)
}
func setAuthCookie(w http.ResponseWriter, name, value string, maxAge time.Duration, secure bool) {
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(maxAge.Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure} //nolint:gosec // Secure is explicit configuration.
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
