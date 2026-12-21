// Package argon2id provides password hashing and verification using Argon2id.
package argon2id

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	memory      = 19 * 1024
	iterations  = 2
	parallelism = 1
	keyLength   = 32
	saltLength  = 16
)

// Hash returns a PHC-formatted Argon2id password hash.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	key := argon2.IDKey([]byte(password), salt, iterations, memory, parallelism, keyLength)
	encode := base64.RawStdEncoding.EncodeToString

	return "$argon2id$v=19$m=19456,t=2,p=1$" + encode(salt) + "$" + encode(key), nil
}

// Verifier verifies PHC-formatted Argon2id password hashes.
type Verifier struct{}

// Verify returns false for malformed hashes or a password mismatch.
func (Verifier) Verify(password, encodedHash string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	parameters := strings.Split(parts[3], ",")
	if len(parameters) != 3 {
		return false
	}
	values := make(map[string]uint32, len(parameters))
	for _, parameter := range parameters {
		keyValue := strings.SplitN(parameter, "=", 2)
		if len(keyValue) != 2 {
			return false
		}
		value, err := strconv.ParseUint(keyValue[1], 10, 32)
		if err != nil {
			return false
		}
		values[keyValue[0]] = uint32(value)
	}
	memoryValue, okMemory := values["m"]
	iterationsValue, okIterations := values["t"]
	parallelismValue, okParallelism := values["p"]
	if !okMemory || !okIterations || !okParallelism || memoryValue == 0 || iterationsValue == 0 || parallelismValue == 0 || parallelismValue > 255 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, iterationsValue, memoryValue, uint8(parallelismValue), uint32(len(expected))) //nolint:gosec // Argon2 output length is bounded by the encoded hash allocation.
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
