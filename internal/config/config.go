// Package config loads server settings from the environment.
package config

import (
	"errors"
	"os"
)

// Config holds the HTTP port, database URL, and JWT verification secret.
type Config struct {
	JWTSecret   string
	ServerPort  string
	DatabaseURL string
}

// Load reads JWT_SECRET, SERVER_PORT, and DATABASE_URL from the environment.
// It returns an error if any variable is unset or empty.
func Load() (Config, error) {
	cfg := Config{
		JWTSecret:   os.Getenv("JWT_SECRET"),
		ServerPort:  os.Getenv("SERVER_PORT"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
	}

	if cfg.JWTSecret == "" {
		return Config{}, errors.New("JWT_SECRET is required")
	}

	if cfg.ServerPort == "" {
		return Config{}, errors.New("SERVER_PORT is required")
	}

	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}

	return cfg, nil
}
