package auth

import "golang.org/x/crypto/bcrypt"

const (
	// PasswordHashCost raises new SECENTRAL password hashes above bcrypt's
	// library default while keeping verification compatible with older hashes.
	PasswordHashCost = 12
	// BCryptMaxPasswordBytes is bcrypt's input limit. Validation rejects longer
	// passwords instead of accepting a value that the hash function cannot store.
	BCryptMaxPasswordBytes = 72
)

func HashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), PasswordHashCost)
	return string(hash), err
}
