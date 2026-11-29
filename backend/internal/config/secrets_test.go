package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSecretEnvFileAndKMS(t *testing.T) {
	masterKey := bytes.Repeat([]byte{0x42}, 32)

	enc, err := EncryptSecret("super-secret-token", masterKey)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}

	// 1. Encrypted env var
	t.Setenv("TEST_SEC_ENV", enc)
	got, err := ResolveSecret("TEST_SEC_ENV", masterKey)
	if err != nil || got != "super-secret-token" {
		t.Fatalf("expected decrypted env secret, got %q, err=%v", got, err)
	}

	// 2. File-mounted secret takes precedence over env
	secretFile := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secretFile, []byte("file-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_SEC_ENV_FILE", secretFile)
	got, err = ResolveSecret("TEST_SEC_ENV_FILE_UNUSED", masterKey)
	_ = got
	got, err = ResolveSecret("TEST_SEC_ENV", masterKey)
	if err != nil || got != "file-secret-value" {
		t.Fatalf("expected file secret, got %q, err=%v", got, err)
	}
}
