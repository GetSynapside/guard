package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const encPrefix = "enc:v1:"

// LoadKMSMasterKey loads a 32-byte AES-256 master key from KMS_MASTER_KEY_FILE or KMS_MASTER_KEY.
// Accepts 64-char hex or standard base64 encoding. Returns nil if not configured.
func LoadKMSMasterKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("KMS_MASTER_KEY"))
	if path := strings.TrimSpace(os.Getenv("KMS_MASTER_KEY_FILE")); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read KMS_MASTER_KEY_FILE: %w", err)
		}
		raw = strings.TrimSpace(string(b))
	}
	if raw == "" {
		return nil, nil
	}
	if len(raw) == 64 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, errors.New("KMS_MASTER_KEY must be 32 bytes (64 hex chars or base64)")
}

// ResolveSecret loads a secret from <envKey>_FILE or <envKey> and decrypts enc:v1: payloads if present.
func ResolveSecret(envKey string, masterKey []byte) (string, error) {
	var raw string
	if path := strings.TrimSpace(os.Getenv(envKey + "_FILE")); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s_FILE: %w", envKey, err)
		}
		raw = strings.TrimSpace(string(b))
	} else {
		raw = strings.TrimSpace(os.Getenv(envKey))
	}

	if strings.HasPrefix(raw, encPrefix) {
		if len(masterKey) != 32 {
			return "", fmt.Errorf("%s is encrypted (%s) but KMS_MASTER_KEY is not configured", envKey, encPrefix)
		}
		return DecryptSecret(raw, masterKey)
	}
	return raw, nil
}

// EncryptSecret encrypts a plaintext secret using AES-256-GCM and returns an enc:v1: envelope.
func EncryptSecret(plaintext string, masterKey []byte) (string, error) {
	if len(masterKey) != 32 {
		return "", errors.New("master key must be 32 bytes")
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptSecret decrypts an enc:v1: envelope using AES-256-GCM.
func DecryptSecret(encoded string, masterKey []byte) (string, error) {
	if !strings.HasPrefix(encoded, encPrefix) {
		return "", errors.New("invalid encrypted secret prefix")
	}
	if len(masterKey) != 32 {
		return "", errors.New("master key must be 32 bytes")
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, encPrefix))
	if err != nil {
		return "", fmt.Errorf("decode secret base64: %w", err)
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(payload) < ns {
		return "", errors.New("encrypted secret payload too short")
	}
	plain, err := gcm.Open(nil, payload[:ns], payload[ns:], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}
