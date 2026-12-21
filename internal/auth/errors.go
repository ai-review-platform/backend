package auth

import "errors"

// ErrInvalidToken indicates that an access token is invalid.
var ErrInvalidToken = errors.New("invalid access token")

// ErrInvalidCredentials indicates that the user or password is not valid.
var ErrInvalidCredentials = errors.New("invalid credentials")

// ErrEmailNotVerified indicates that the user's email is not confirmed.
var ErrEmailNotVerified = errors.New("email is not verified")

// ErrInvalidRequest indicates malformed login input.
var ErrInvalidRequest = errors.New("invalid login request")
