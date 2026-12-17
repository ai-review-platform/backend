// Command server starts the HTTP API for checking user sessions.
package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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

	router := newRouter(pool, cfg.JWTSecret)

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
	tokenVerifier := jwtadapter.NewTokenVerifier(secretKey)
	sessionRepository := postgres.NewSessionRepository(pool)

	authService := auth.NewService(
		tokenVerifier,
		sessionRepository,
	)

	sessionHandler := httpadapter.NewSessionHandler(
		authService.CheckSession,
	)

	return httpadapter.NewRouter(sessionHandler)
}
