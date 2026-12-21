package auth

import "errors"

// ErrInvalidToken indicates that an access token is invalid.
var ErrInvalidToken = errors.New("invalid access token")
