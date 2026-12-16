package ncrypt

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestSilentSignWithEphemeralRSAKey(t *testing.T) {
	provider, err := NCryptOpenStorageProvider("Microsoft Software Key Storage Provider")
	if err != nil {
		t.Fatal(err)
	}
	defer NCryptFreeObject(provider)
	// A NULL key name creates an ephemeral key in the software provider.
	key, err := NCryptCreatePersistedKey(provider, "", ALG_RSA, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer NCryptFreeObject(key)
	if err := NCryptFinalizeKey(key, 0); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("nCryptAgent silent signing test"))
	sig, err := NCryptSignHash(key, digest[:], "SHA256", true)
	if err != nil || len(sig) == 0 {
		t.Fatalf("silent RSA signing: length=%d err=%v", len(sig), err)
	}
}

func TestOpenKeyReportsReturnedStatusInsteadOfLastError(t *testing.T) {
	_, err := NCryptOpenKey(0, "invalid-provider-test", 0, NCRYPT_SILENT_FLAG)
	if err == nil {
		t.Fatal("expected invalid provider handle error")
	}
	var status windows.Errno
	if !errors.As(err, &status) || status == 0 {
		t.Fatalf("error must wrap the nonzero NCrypt status: %v", err)
	}
	if strings.Contains(err.Error(), "The operation completed successfully") {
		t.Fatalf("misleading success message: %v", err)
	}
}
