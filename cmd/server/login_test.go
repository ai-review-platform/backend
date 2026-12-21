package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/tests/testutils"
)

//nolint:gocognit // This integration scenario intentionally checks the full login contract.
func TestLoginIntegration(t *testing.T) {
	pool := testutils.SetupTestDB(t)
	const password = "correct horse battery staple"
	const userID = "550e8400-e29b-41d4-a716-446655440010"
	const email = "Login.User@example.com"

	testutils.CreateUser(t, pool, testutils.UserOptions{
		ID: userID, Email: email, Name: "Login User", EmailVerified: true,
	})
	testutils.CreatePasswordCredential(t, pool, userID, testutils.Argon2idHash(t, password))
	testutils.CreateUser(t, pool, testutils.UserOptions{
		ID: "550e8400-e29b-41d4-a716-446655440011", Email: "unverified@example.com", Name: "Unverified",
	})
	testutils.CreatePasswordCredential(t, pool, "550e8400-e29b-41d4-a716-446655440011", testutils.Argon2idHash(t, password))
	router := newRouter(pool, testSecretKey)

	t.Run("valid credentials are case insensitive and establish a session", func(t *testing.T) {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"LOGIN.USER@EXAMPLE.COM","password":"correct horse battery staple"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)

		if response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Fatalf("expected empty 200 response, got %d with body %q", response.Code, response.Body.String())
		}
		cookies := response.Result().Cookies()
		if len(cookies) != 2 {
			t.Fatalf("expected access and refresh cookies, got %d", len(cookies))
		}
		var accessCookie, refreshCookie *http.Cookie
		for _, cookie := range cookies {
			if cookie.Name == "access_token" {
				accessCookie = cookie
			}
			if cookie.Name == "refresh_token" {
				refreshCookie = cookie
			}
			wantPath := "/api"
			if cookie.Name == "refresh_token" {
				wantPath = "/api/auth/refresh"
			}
			if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != wantPath {
				t.Errorf("cookie %q has insecure attributes: %+v", cookie.Name, cookie)
			}
		}
		if accessCookie == nil || refreshCookie == nil || accessCookie.Value == "" || refreshCookie.Value == "" {
			t.Fatal("expected non-empty access and refresh cookies")
		}

		sessionRequest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/session", nil)
		sessionRequest.AddCookie(accessCookie)
		sessionResponse := httptest.NewRecorder()
		router.ServeHTTP(sessionResponse, sessionRequest)
		if sessionResponse.Code != http.StatusOK {
			t.Fatalf("expected session 200, got %d", sessionResponse.Code)
		}
		var session struct {
			UserID string `json:"userId"`
		}
		if err := json.NewDecoder(sessionResponse.Body).Decode(&session); err != nil {
			t.Fatal(err)
		}
		if session.UserID != userID {
			t.Fatalf("expected userId %q, got %q", userID, session.UserID)
		}

		var sessionCount, refreshCount int
		if err := pool.QueryRow(t.Context(), "SELECT COUNT(*) FROM sessions WHERE user_id = $1", userID).Scan(&sessionCount); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(t.Context(), "SELECT COUNT(*) FROM refresh_tokens rt JOIN sessions s ON s.id = rt.session_id WHERE s.user_id = $1 AND rt.token_hash <> $2 AND length(rt.token_hash) = 43", userID, refreshCookie.Value).Scan(&refreshCount); err != nil {
			t.Fatal(err)
		}
		if sessionCount != 1 || refreshCount != 1 {
			t.Fatalf("expected one session and one refresh token, got %d and %d", sessionCount, refreshCount)
		}

		refreshRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
		refreshRequest.AddCookie(refreshCookie)
		refreshResponse := httptest.NewRecorder()
		router.ServeHTTP(refreshResponse, refreshRequest)
		if refreshResponse.Code != http.StatusOK || len(refreshResponse.Result().Cookies()) != 2 {
			t.Fatalf("expected refresh 200 with rotated cookies, got %d and %d cookies: %s", refreshResponse.Code, len(refreshResponse.Result().Cookies()), refreshResponse.Body.String())
		}
		if refreshResponse.Result().Cookies()[1].Value == refreshCookie.Value {
			t.Fatal("expected refresh token rotation")
		}
		var newAccessCookie *http.Cookie
		for _, cookie := range refreshResponse.Result().Cookies() {
			if cookie.Name == "access_token" {
				newAccessCookie = cookie
			}
		}
		newSessionRequest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/auth/session", nil)
		newSessionRequest.AddCookie(newAccessCookie)
		newSessionResponse := httptest.NewRecorder()
		router.ServeHTTP(newSessionResponse, newSessionRequest)
		if newSessionResponse.Code != http.StatusOK {
			t.Fatalf("expected the new access token to work, got %d", newSessionResponse.Code)
		}

		replayRequest := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
		replayRequest.AddCookie(refreshCookie)
		replayResponse := httptest.NewRecorder()
		router.ServeHTTP(replayResponse, replayRequest)
		if replayResponse.Code != http.StatusUnauthorized {
			t.Fatalf("expected replay to be unauthorized, got %d", replayResponse.Code)
		}
		var replayError struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(replayResponse.Body).Decode(&replayError); err != nil {
			t.Fatal(err)
		}
		if replayError.Code != "REFRESH_TOKEN_INVALID" {
			t.Fatalf("expected REFRESH_TOKEN_INVALID, got %q", replayError.Code)
		}
		var revoked bool
		if err := pool.QueryRow(t.Context(), "SELECT revoked_at IS NOT NULL FROM sessions WHERE user_id = $1", userID).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if !revoked {
			t.Fatal("expected replay to revoke the session")
		}
	})

	tests := []struct {
		name string
		body string
		want int
		code string
	}{
		{"wrong password", `{"email":"login.user@example.com","password":"wrong"}`, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
		{"unknown user", `{"email":"missing@example.com","password":"wrong"}`, http.StatusUnauthorized, "INVALID_CREDENTIALS"},
		{"unverified email", `{"email":"UNVERIFIED@example.com","password":"correct horse battery staple"}`, http.StatusForbidden, "EMAIL_NOT_VERIFIED"},
		{"invalid body", `{"email":"login.user@example.com"}`, http.StatusBadRequest, "INVALID_REQUEST"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(test.body))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("expected %d, got %d", test.want, response.Code)
			}
			var body struct {
				Code string `json:"code"`
			}
			if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Code != test.code {
				t.Fatalf("expected code %q, got %q", test.code, body.Code)
			}
		})
	}
}

//nolint:gocognit // The table-driven integration test intentionally covers the public refresh error contract.
func TestRefreshIntegration(t *testing.T) {
	pool := testutils.SetupTestDB(t)
	const userID = "550e8400-e29b-41d4-a716-446655440020"
	const email = "refresh.user@example.com"
	const password = "correct horse battery staple"
	testutils.CreateUser(t, pool, testutils.UserOptions{ID: userID, Email: email, Name: "Refresh User", EmailVerified: true})
	testutils.CreatePasswordCredential(t, pool, userID, testutils.Argon2idHash(t, password))
	router := newRouter(pool, testSecretKey)

	login := func(t *testing.T) *http.Cookie {
		t.Helper()
		testutils.CreateUser(t, pool, testutils.UserOptions{ID: userID, Email: email, Name: "Refresh User", EmailVerified: true})
		testutils.CreatePasswordCredential(t, pool, userID, testutils.Argon2idHash(t, password))
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"refresh.user@example.com","password":"correct horse battery staple"}`))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("login failed: %d %s", response.Code, response.Body.String())
		}
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "refresh_token" {
				return cookie
			}
		}
		t.Fatal("login did not return refresh cookie")
		return nil
	}

	t.Run("all refresh error codes", func(t *testing.T) {
		testutils.CleanupTestDB(t, pool)
		tests := []struct {
			name       string
			mutateSQL  string
			cookie     string
			wantStatus int
			wantCode   string
		}{
			{name: "missing", wantStatus: http.StatusUnauthorized, wantCode: "REFRESH_TOKEN_MISSING"},
			{name: "invalid", cookie: "not-a-refresh-token", wantStatus: http.StatusUnauthorized, wantCode: "REFRESH_TOKEN_INVALID"},
			{name: "expired", mutateSQL: "UPDATE refresh_tokens SET created_at = NOW() - INTERVAL '2 minutes', expires_at = NOW() - INTERVAL '1 minute'", wantStatus: http.StatusUnauthorized, wantCode: "REFRESH_TOKEN_EXPIRED"},
			{name: "revoked session", mutateSQL: "UPDATE sessions SET revoked_at = NOW()", wantStatus: http.StatusUnauthorized, wantCode: "SESSION_REVOKED"},
			{name: "expired session", mutateSQL: "UPDATE sessions SET created_at = NOW() - INTERVAL '2 minutes', expires_at = NOW() - INTERVAL '1 minute'", wantStatus: http.StatusUnauthorized, wantCode: "SESSION_EXPIRED"},
		}
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				testutils.CleanupTestDB(t, pool)
				refreshCookie := test.cookie
				if refreshCookie == "" && test.mutateSQL != "" {
					refreshCookie = login(t).Value
					if test.mutateSQL != "" {
						if _, err := pool.Exec(t.Context(), test.mutateSQL); err != nil {
							t.Fatal(err)
						}
					}
				}
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
				if refreshCookie != "" {
					request.AddCookie(&http.Cookie{Name: "refresh_token", Value: refreshCookie, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != test.wantStatus {
					t.Fatalf("expected %d, got %d", test.wantStatus, response.Code)
				}
				var body struct {
					Code string `json:"code"`
				}
				if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body.Code != test.wantCode {
					t.Fatalf("expected %q, got %q", test.wantCode, body.Code)
				}
			})
		}
	})

	t.Run("concurrent rotation has one winner and replay revokes session", func(t *testing.T) {
		testutils.CleanupTestDB(t, pool)
		refreshCookie := login(t)
		responses := make([]int, 2)
		var wait sync.WaitGroup
		wait.Add(2)
		for i := range responses {
			go func(index int) {
				defer wait.Done()
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
				request.AddCookie(refreshCookie)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				responses[index] = response.Code
			}(i)
		}
		wait.Wait()
		successful, unauthorized := 0, 0
		for _, status := range responses {
			switch status {
			case http.StatusOK:
				successful++
			case http.StatusUnauthorized:
				unauthorized++
			}
		}
		if successful != 1 || unauthorized != 1 {
			t.Fatalf("expected one successful and one rejected rotation, got %v", responses)
		}
		var revoked bool
		if err := pool.QueryRow(t.Context(), "SELECT revoked_at IS NOT NULL FROM sessions").Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if !revoked {
			t.Fatal("expected the replaying concurrent request to revoke the session")
		}
	})

	t.Run("database unavailable returns internal error", func(t *testing.T) {
		testutils.CleanupTestDB(t, pool)
		refreshCookie := login(t)
		closedPool, err := pgxpool.NewWithConfig(t.Context(), pool.Config())
		if err != nil {
			t.Fatalf("failed to create pool: %v", err)
		}
		closedPool.Close()

		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
		request.AddCookie(refreshCookie)
		response := httptest.NewRecorder()
		newRouter(closedPool, testSecretKey).ServeHTTP(response, request)
		if response.Code != http.StatusInternalServerError {
			t.Fatalf("expected status 500, got %d", response.Code)
		}
		var body struct {
			Code string `json:"code"`
		}
		if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Code != "INTERNAL_ERROR" {
			t.Fatalf("expected INTERNAL_ERROR, got %q", body.Code)
		}
	})

	t.Run("new refresh token can be used successfully", func(t *testing.T) {
		testutils.CleanupTestDB(t, pool)
		oldCookie := login(t)
		refresh := func(cookie *http.Cookie) *http.Cookie {
			t.Helper()
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/auth/refresh", nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("refresh failed: %d %s", response.Code, response.Body.String())
			}
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "refresh_token" {
					return cookie
				}
			}
			t.Fatal("refresh did not return a new refresh cookie")
			return nil
		}

		newCookie := refresh(oldCookie)
		if newCookie.Value == oldCookie.Value {
			t.Fatal("expected refresh token rotation")
		}
		latestCookie := refresh(newCookie)
		if latestCookie.Value == newCookie.Value {
			t.Fatal("expected the second refresh to rotate the token again")
		}
	})
}
