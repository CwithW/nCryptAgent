package ncrypt

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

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
