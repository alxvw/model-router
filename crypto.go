package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const secretPrefix = "enc:v1:"

func randomToken(prefix string, nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func last4(s string) string {
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}

// loadMasterKey resolves the AES-256 key used for provider secrets: the
// MODELROUTER_MASTER_KEY env (64 hex chars, or any passphrase hashed with
// SHA-256), else master.key beside the data file, generated once at 0600.
func loadMasterKey(dataDir string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv("MODELROUTER_MASTER_KEY")); v != "" {
		if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
			return b, nil
		}
		sum := sha256.Sum256([]byte(v))
		return sum[:], nil
	}
	path := filepath.Join(dataDir, "master.key")
	b, err := os.ReadFile(path)
	if err == nil {
		raw, derr := hex.DecodeString(strings.TrimSpace(string(b)))
		if derr != nil || len(raw) != 32 {
			return nil, fmt.Errorf("master key file %s is corrupt; fix it or set MODELROUTER_MASTER_KEY", path)
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func newGCM(masterKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptSecret returns "enc:v1:" + base64url(nonce || ciphertext || tag).
func encryptSecret(masterKey []byte, plain string) (string, error) {
	gcm, err := newGCM(masterKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return secretPrefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func decryptSecret(masterKey []byte, stored string) (string, error) {
	gcm, err := newGCM(masterKey)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, secretPrefix))
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Account passwords: salted iterated SHA-256, compared in constant time.
const passwordIterations = 100000

func hashPassword(password string, salt []byte, iterations int) string {
	sum := sha256.Sum256(append(append([]byte{}, salt...), []byte(password)...))
	for i := 1; i < iterations; i++ {
		round := make([]byte, 0, len(sum)+len(salt))
		round = append(round, sum[:]...)
		round = append(round, salt...)
		sum = sha256.Sum256(round)
	}
	return hex.EncodeToString(sum[:])
}

func verifyPassword(passHashHex string, salt []byte, iterations int, password string) bool {
	if iterations <= 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashPassword(password, salt, iterations)), []byte(passHashHex)) == 1
}
