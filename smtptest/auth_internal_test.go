package smtptest

import (
	"slices"
	"testing"
)

func TestOfferedMechanisms(t *testing.T) {
	if got := offeredMechanisms(false); !slices.Equal(got, []string{"PLAIN", "LOGIN", "CRAM-MD5"}) {
		t.Fatalf("offeredMechanisms(false) = %q", got)
	}
	if got := offeredMechanisms(true); slices.Contains(got, "CRAM-MD5") || len(got) == 0 {
		t.Fatalf("offeredMechanisms(true) = %q, want no CRAM-MD5", got)
	}
}
