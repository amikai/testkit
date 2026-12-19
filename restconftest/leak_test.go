package restconftest

import (
	"testing"

	"github.com/amikai/testkit/internal/leaktest"
)

func TestMain(m *testing.M) {
	leaktest.VerifyMain(m)
}
