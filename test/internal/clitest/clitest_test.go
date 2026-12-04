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
