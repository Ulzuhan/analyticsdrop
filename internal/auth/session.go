package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
)

// Session is who the cookie says is asking. Groups are NOT trusted from
// the cookie: they are reloaded from live UserInfo before authorizing
// each request (see revocation.go), so removing someone from a group
// locks them out on their next request without touching this service.
type Session struct {
	UserID    string   `json:"user_id"`
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	SessionID string   `json:"session_id,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	IsAdmin   bool     `json:"is_admin"`
	CreatedAt int64    `json:"created_at"`
}

// seal encrypts with AES-GCM under SHA256(secret). The secret signs and
// seals; rotating it invalidates every cookie and every stored token
// proof at once, which is the documented emergency brake.
func seal(plaintext, secret []byte) (string, error) {
	sum := sha256.Sum256(secret)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, nil)), nil
}

func openSeal(encoded string, secret []byte) ([]byte, error) {
	raw, err := base64.URLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(secret)
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize() {
		return nil, errors.New("sealed session too short")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}
