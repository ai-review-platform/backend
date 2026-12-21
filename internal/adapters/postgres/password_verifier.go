package postgres

import (
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2idVerifier verifies PHC-formatted Argon2id password hashes.
type Argon2idVerifier struct{}

// Verify returns false for malformed hashes or a password mismatch.
func (Argon2idVerifier) Verify(password, encodedHash string) bool {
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
	memory, okMemory := values["m"]
	iterations, okIterations := values["t"]
	parallelism, okParallelism := values["p"]
	if !okMemory || !okIterations || !okParallelism || memory == 0 || iterations == 0 || parallelism == 0 || parallelism > 255 {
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
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(parallelism), uint32(len(expected))) //nolint:gosec // Argon2 output length is bounded by the encoded hash allocation.
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
