package clitest

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCIEnabled(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"0":     false,
		"false": false,
		"FALSE": false,
		"False": false,
		"1":     true,
		"true":  true,
		"TRUE":  true,
		"yes":   true,
	}
	for v, want := range cases {
		t.Run(v, func(t *testing.T) {
			t.Setenv("CI", v)
			assert.Equal(t, want, CIEnabled())
		})
	}
}

func TestEnv(t *testing.T) {
	t.Setenv("CLITEST_DROP_ME", "1")
	t.Setenv("CLITEST_KEEP_ME", "2")
	env := Env(func(k string) bool { return k == "CLITEST_DROP_ME" }, "CLITEST_EXTRA=3")
	assert.NotContains(t, env, "CLITEST_DROP_ME=1")
	assert.Contains(t, env, "CLITEST_KEEP_ME=2")
	assert.Contains(t, env, "CLITEST_EXTRA=3")
}
