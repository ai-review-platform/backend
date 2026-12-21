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

// LoginHandler exposes the login use case and its cookie policy.
type LoginHandler struct {
	login           func(context.Context, string, string, time.Duration, time.Duration) (auth.LoginResult, error)
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
	cookieSecure    bool
}

// NewLoginHandler creates a login HTTP handler.
func NewLoginHandler(
	login func(context.Context, string, string, time.Duration, time.Duration) (auth.LoginResult, error),
	accessTokenTTL time.Duration,
	refreshTokenTTL time.Duration,
	cookieSecure bool,
) *LoginHandler {
	return &LoginHandler{
		login: login, accessTokenTTL: accessTokenTTL, refreshTokenTTL: refreshTokenTTL, cookieSecure: cookieSecure,
	}
}

// Login authenticates credentials and sets access and refresh cookies.
func (h *LoginHandler) Login(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(&request); err != nil || request.Email == "" || request.Password == "" {
		writeLoginError(w, http.StatusBadRequest, "INVALID_REQUEST", "Некорректные данные для входа")
		return
	}

	result, err := h.login(r.Context(), request.Email, request.Password, h.accessTokenTTL, h.refreshTokenTTL)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidRequest):
			writeLoginError(w, http.StatusBadRequest, "INVALID_REQUEST", "Некорректные данные для входа")
		case errors.Is(err, auth.ErrInvalidCredentials):
			writeLoginError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Неверный email или пароль")
		case errors.Is(err, auth.ErrEmailNotVerified):
			writeLoginError(w, http.StatusForbidden, "EMAIL_NOT_VERIFIED", "Подтвердите email перед входом")
		default:
			writeLoginError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Внутренняя ошибка сервера")
		}
		return
	}

	setAuthCookie(w, "access_token", result.AccessToken, h.accessTokenTTL, h.cookieSecure)
	setAuthCookie(w, "refresh_token", result.RefreshToken, h.refreshTokenTTL, h.cookieSecure)
	w.WriteHeader(http.StatusOK)
}

func setAuthCookie(w http.ResponseWriter, name, value string, maxAge time.Duration, secure bool) {
	// Secure is deliberately runtime-configurable so localhost can use HTTP.
	cookie := &http.Cookie{ //nolint:gosec // Secure is set immediately from explicit configuration.
		Name: name, Value: value, Path: "/", MaxAge: int(maxAge.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
	cookie.Secure = secure
	http.SetCookie(w, cookie)
}

func writeLoginError(w http.ResponseWriter, status int, code, userError string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(struct {
		Code      string `json:"code"`
		UserError string `json:"userError"`
	}{Code: code, UserError: userError}); err != nil {
		return
	}
}
