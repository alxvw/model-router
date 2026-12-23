package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	secretPrefix   = "enc:v1:"
	secretPrefixV2 = "enc:v2:"
)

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

const minMaskSecretLen = 12

func last4(s string) string {
	if len(s) < minMaskSecretLen {
		return "" // never store/return most of a short secret
	}
	return s[len(s)-4:]
}

// loadMasterKey resolves the AES-256 key used for provider secrets: the
// MODELROUTER_MASTER_KEY env (64 hex chars, or passphrase stretched with
// PBKDF2-HMAC-SHA256 and master.salt), else master.key beside the data file,
// generated once at 0600.
func loadMasterKey(dataDir string) ([]byte, error) {
	key, _, err := loadMasterKeyWithLegacy(dataDir)
	return key, err
}

// loadMasterKeyWithLegacy also returns the legacy unsalted-SHA-256 passphrase
// key (when env uses a passphrase) so existing ciphertexts can be migrated.
func loadMasterKeyWithLegacy(dataDir string) ([]byte, []byte, error) {
	if v := strings.TrimSpace(os.Getenv("MODELROUTER_MASTER_KEY")); v != "" {
		if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
			return b, nil, nil
		}
		salt, err := loadOrCreateMasterSalt(dataDir)
		if err != nil {
			return nil, nil, err
		}
		key := pbkdf2SHA256([]byte(v), salt, pbkdf2Iterations, 32)
		legacy := sha256.Sum256([]byte(v))
		return key, legacy[:], nil
	}
	path := filepath.Join(dataDir, "master.key")
	readKey := func() ([]byte, error) {
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("master key %s is not a regular file", path)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return nil, fmt.Errorf("secure master key %s: %w", path, err)
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw, derr := hex.DecodeString(strings.TrimSpace(string(b)))
		if derr != nil || len(raw) != 32 {
			return nil, fmt.Errorf("master key file %s is corrupt; fix it or set MODELROUTER_MASTER_KEY", path)
		}
		return raw, nil
	}
	raw, err := readKey()
	if err == nil {
		return raw, nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, err := readKey()
			return raw, nil, err
		}
		return nil, nil, err
	}
	_, werr := f.WriteString(hex.EncodeToString(key) + "\n")
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return nil, nil, werr
	}
	if cerr != nil {
		return nil, nil, cerr
	}
	return key, nil, nil
}

func loadOrCreateMasterSalt(dataDir string) ([]byte, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dataDir, "master.salt")
	readSalt := func() ([]byte, error) {
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("master salt %s is not a regular file", path)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(path, 0o600); err != nil {
				return nil, fmt.Errorf("secure master salt %s: %w", path, err)
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw, derr := hex.DecodeString(strings.TrimSpace(string(b)))
		if derr != nil || len(raw) != 16 {
			return nil, fmt.Errorf("master salt file %s is corrupt", path)
		}
		return raw, nil
	}
	salt, err := readSalt()
	if err == nil {
		return salt, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	salt = make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return readSalt()
		}
		return nil, err
	}
	_, werr := f.WriteString(hex.EncodeToString(salt) + "\n")
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	return salt, nil
}

func newGCM(masterKey []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptSecret returns legacy "enc:v1:" + base64url(nonce || ciphertext || tag).
// New provider secrets use encryptSecretFor with record AAD.
func encryptSecret(masterKey []byte, plain string) (string, error) {
	return encryptSecretV1(masterKey, plain)
}

func encryptSecretV1(masterKey []byte, plain string) (string, error) {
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

// encryptSecretFor binds ciphertext to the provider record id via AEAD AAD.
func encryptSecretFor(masterKey []byte, plain, context string) (string, error) {
	gcm, err := newGCM(masterKey)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := []byte("model-router-provider:v2:" + context)
	sealed := gcm.Seal(nonce, nonce, []byte(plain), aad)
	return secretPrefixV2 + base64.RawURLEncoding.EncodeToString(sealed), nil
}

func decryptSecret(masterKey []byte, stored string) (string, error) {
	if strings.HasPrefix(stored, secretPrefixV2) {
		return "", errors.New("v2 ciphertext requires record context")
	}
	return decryptSecretFor(masterKey, stored, "")
}

func decryptSecretFor(masterKey []byte, stored, context string) (string, error) {
	var b64 string
	var aad []byte
	switch {
	case strings.HasPrefix(stored, secretPrefixV2):
		b64 = strings.TrimPrefix(stored, secretPrefixV2)
		aad = []byte("model-router-provider:v2:" + context)
	case strings.HasPrefix(stored, secretPrefix):
		b64 = strings.TrimPrefix(stored, secretPrefix)
	default:
		return "", errors.New("missing secret prefix")
	}
	gcm, err := newGCM(masterKey)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Account passwords: legacy salted iterated SHA-256 plus PBKDF2-HMAC-SHA256
// for newly created/reset accounts, compared in constant time.
const (
	passwordIterations   = 100000 // legacy accounts
	pbkdf2Iterations     = 210000
	accountKDFLegacy     = "sha256-iter"
	accountKDFPBKDF2     = "pbkdf2-sha256"
	accountIterationsMax = 500000
	configBackupFileVer  = 2
	configBackupFileVer1 = 1
)

// Configuration backups are JSON files encrypted with AES-256-GCM using a
// PBKDF2-HMAC-SHA256 key derived from the backup password.
const (
	configBackupFileFormat = "model-router-config-encrypted"
	configBackupAAD        = "model-router-config:v1"
	configBackupIterLimit  = 500000
)

type configBackupFile struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Data       string `json:"data"`
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	if iterations <= 0 || keyLen <= 0 {
		return nil
	}
	mac := hmac.New(sha256.New, password)
	hashLen := mac.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	var idx [4]byte
	for block := 1; block <= blocks; block++ {
		mac.Reset()
		mac.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		mac.Write(idx[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func deriveBackupKey(kdf, password string, salt []byte, iterations int) ([]byte, error) {
	if iterations < passwordIterations || iterations > configBackupIterLimit {
		return nil, errors.New("invalid backup key derivation parameters")
	}
	switch kdf {
	case accountKDFLegacy:
		return hex.DecodeString(hashPassword(password, salt, iterations))
	case accountKDFPBKDF2:
		return pbkdf2SHA256([]byte(password), salt, iterations, 32), nil
	default:
		return nil, errors.New("unsupported backup kdf")
	}
}

func encryptConfigBackup(password string, payload []byte) (string, error) {
	salt, nonce := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	key, err := deriveBackupKey(accountKDFPBKDF2, password, salt, pbkdf2Iterations)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	env := configBackupFile{
		Format: configBackupFileFormat, Version: configBackupFileVer, KDF: accountKDFPBKDF2, Iterations: pbkdf2Iterations,
		Salt: base64.RawURLEncoding.EncodeToString(salt), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Data: base64.RawURLEncoding.EncodeToString(gcm.Seal(nil, nonce, payload, []byte(configBackupAAD))),
	}
	b, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func decryptConfigBackup(password, blob string) ([]byte, error) {
	bad := errors.New("wrong password or corrupted backup")
	var env configBackupFile
	if err := json.Unmarshal([]byte(blob), &env); err != nil {
		return nil, errors.New("not a Model Router configuration backup")
	}
	if env.Format != configBackupFileFormat {
		return nil, errors.New("unsupported backup format or version")
	}
	validKDF := false
	switch env.Version {
	case configBackupFileVer1:
		validKDF = env.KDF == accountKDFLegacy
	case configBackupFileVer:
		validKDF = env.KDF == accountKDFPBKDF2
	}
	if !validKDF {
		return nil, errors.New("unsupported backup format or version")
	}
	salt, err := base64.RawURLEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 16 {
		return nil, bad
	}
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil || len(nonce) != 12 {
		return nil, bad
	}
	ct, err := base64.RawURLEncoding.DecodeString(env.Data)
	if err != nil || len(ct) < 16 {
		return nil, bad
	}
	key, err := deriveBackupKey(env.KDF, password, salt, env.Iterations)
	if err != nil {
		return nil, bad
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, bad
	}
	plain, err := gcm.Open(nil, nonce, ct, []byte(configBackupAAD))
	if err != nil {
		return nil, bad
	}
	return plain, nil
}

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

func verifyAccountPassword(a *Account, password string) bool {
	if a == nil {
		return false
	}
	salt, err := hex.DecodeString(a.Salt)
	if err != nil || len(salt) == 0 || a.Iterations <= 0 || a.Iterations > accountIterationsMax {
		return false
	}
	switch a.KDF {
	case accountKDFPBKDF2:
		if a.Iterations < 100000 {
			return false
		}
		hash := hex.EncodeToString(pbkdf2SHA256([]byte(password), salt, a.Iterations, 32))
		return subtle.ConstantTimeCompare([]byte(hash), []byte(a.PassHash)) == 1
	case "", accountKDFLegacy:
		if a.Iterations < passwordIterations {
			return false
		}
		return verifyPassword(a.PassHash, salt, a.Iterations, password)
	default:
		return false
	}
}

var (
	dummyLegacySalt = []byte("model-router-dummy-legacy-salt")
	dummyLegacyHash = hashPassword("model-router-dummy-password", dummyLegacySalt, passwordIterations)
)

// padLegacyHash executes the legacy salted-SHA-256 work so PBKDF2 and legacy
// accounts plus unknown usernames all pay one PBKDF2 plus one legacy derivation.
func padLegacyHash(password string) {
	got := hashPassword(password, dummyLegacySalt, passwordIterations)
	_ = subtle.ConstantTimeCompare([]byte(got), []byte(dummyLegacyHash))
}
