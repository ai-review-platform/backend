// Command server starts the HTTP API for checking user sessions.
package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ai-review-platform/backend/internal/adapters/argon2id"
	httpadapter "github.com/ai-review-platform/backend/internal/adapters/http"
	jwtadapter "github.com/ai-review-platform/backend/internal/adapters/jwt"
	"github.com/ai-review-platform/backend/internal/adapters/postgres"
	"github.com/ai-review-platform/backend/internal/auth"
	"github.com/ai-review-platform/backend/internal/config"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}

	pool, err := postgres.NewPool(context.Background(), cfg.DatabaseURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()

	log.Println("Successfully connected to PostgreSQL")

	router := newRouterWithConfig(pool, cfg)

	server := &http.Server{
		Addr:              ":" + cfg.ServerPort,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Println("Starting server on port", cfg.ServerPort)

	if err := server.ListenAndServe(); err != nil {
		log.Println("Server stopped:", err)
	}
}

func newRouter(pool *pgxpool.Pool, secretKey string) *http.ServeMux {
	return newRouterWithConfig(pool, config.Config{
		JWTSecret:       secretKey,
		AccessTokenTTL:  15 * time.Minute,
		RefreshTokenTTL: 30 * 24 * time.Hour,
	})
}

func newRouterWithConfig(pool *pgxpool.Pool, cfg config.Config) *http.ServeMux {
	secretKey := cfg.JWTSecret
	tokenVerifier := jwtadapter.NewTokenVerifier(secretKey)
	sessionRepository := postgres.NewSessionRepository(pool)
	loginRepository := postgres.NewLoginRepository(pool)
	tokenIssuer := jwtadapter.NewTokenIssuer(secretKey)

	authService := auth.NewService(
		tokenVerifier,
		sessionRepository,
	)
	loginService := auth.NewLoginService(
		loginRepository,
		argon2id.Verifier{},
		tokenIssuer,
		loginRepository,
	)

	sessionHandler := httpadapter.NewSessionHandler(
		authService.CheckSession,
	)
	loginHandler := httpadapter.NewLoginHandler(
		loginService.Login,
		cfg.AccessTokenTTL,
		cfg.RefreshTokenTTL,
		cfg.CookieSecure,
	)
	loginHandler.SetRefresh(loginService.Refresh)

	return httpadapter.NewRouter(sessionHandler, loginHandler)
}
