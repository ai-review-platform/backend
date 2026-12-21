package auth

import "errors"

// ErrInvalidToken indicates that an access token is invalid.
var ErrInvalidToken = errors.New("invalid access token")

// ErrExpiredToken indicates that an access token has expired.
var ErrExpiredToken = errors.New("expired access token")

// ErrSessionRevoked indicates that a session was revoked.
var ErrSessionRevoked = errors.New("session revoked")

// ErrSessionExpired indicates that a session has expired.
var ErrSessionExpired = errors.New("session expired")

// ErrRefreshTokenInvalid indicates that a refresh token is invalid or reused.
var ErrRefreshTokenInvalid = errors.New("invalid refresh token")

// ErrRefreshTokenExpired indicates that a refresh token has expired.
var ErrRefreshTokenExpired = errors.New("expired refresh token")

// ErrInvalidCredentials indicates that the user or password is not valid.
var ErrInvalidCredentials = errors.New("invalid credentials")

// ErrEmailNotVerified indicates that the user's email is not confirmed.
var ErrEmailNotVerified = errors.New("email is not verified")

// ErrInvalidRequest indicates malformed login input.
var ErrInvalidRequest = errors.New("invalid login request")
