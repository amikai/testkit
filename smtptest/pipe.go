package smtptest

import "github.com/amikai/testkit/wiretest"

// PipeListener aliases [wiretest.PipeListener] for backwards compatibility.
// New code should use [wiretest.NewPipeListener] directly.
type PipeListener = wiretest.PipeListener

// NewPipeListener returns an open [wiretest.PipeListener].
func NewPipeListener() *PipeListener {
	return wiretest.NewPipeListener()
}
