package sshtest

import (
	"slices"
	"time"
)

type exchangeAction uint8

const (
	actReply exchangeAction = iota
	actDrop
	actChunks
)

// Exchange is one received command offered to the hook set by
// [Server.SetOnCommand], together with the reply the server is about to send.
// Change the fields to change the reply, or replace its text with
// [Exchange.Drop], [Exchange.SendRaw], or [Exchange.SendChunks]. The last of
// those calls wins.
//
// Hooks run synchronously on the session's goroutine and concurrently across
// sessions. The command is recorded when the hook returns, so do not wait for it
// there. Do not block, do not call [Server.Close] or t.Fatal, and do not retain
// [*Exchange] after the hook returns. Use Delay to postpone replies. A panic in a
// hook is reported through t.Errorf and ends its session.
type Exchange struct {
	// Command is a copy. Changing it does not change the recorded command.
	Command

	// Output is the text to print, sent the way [Server.SetOutput] describes.
	Output string

	// NextMode names the mode the session moves to, or is empty to stay. An
	// unknown name is reported through t.Errorf, or logged if the server has no
	// t, and the session stays in its mode. Exec requests ignore it.
	NextMode string

	// ExitStatus is the exit status of an exec request. Shells ignore it.
	ExitStatus uint32

	// Delay postpones the reply, whatever it is. The end of the session
	// interrupts it.
	Delay time.Duration

	// CloseConn closes the network connection after the reply, without an exit
	// status. Together with [Exchange.Drop] nothing is sent before that.
	CloseConn bool

	action exchangeAction
	chunks []Chunk
}

// Chunk is one write of [Exchange.SendChunks].
type Chunk struct {
	Delay time.Duration // wait before writing Data
	Data  string        // sent as is
}

// Drop sends neither output nor prompt, as a hung device does. An exec request
// also gets no exit status, and its channel stays open until the client closes
// it.
//
// A mode change still happens. If the new mode has a password, the next line is
// taken as that password. Set NextMode to "" to stay in the current mode.
func (e *Exchange) Drop() {
	e.action, e.chunks = actDrop, nil
}

// SendRaw sends b as is in place of the output and prompt. As with
// [Exchange.Drop], a mode change still happens. On an exec request, SendRaw
// still sends [Exchange.ExitStatus] and closes the channel once b is written
// (unless [Exchange.CloseConn] is set).
func (e *Exchange) SendRaw(b []byte) {
	e.SendChunks(Chunk{Data: string(b)})
}

// SendChunks sends each chunk as is and in its own write, after its delay, in
// place of the output and prompt. As with [Exchange.Drop], a mode change still
// happens. On an exec request, SendChunks still sends [Exchange.ExitStatus]
// and closes the channel once all chunks are written (unless
// [Exchange.CloseConn] is set).
func (e *Exchange) SendChunks(chunks ...Chunk) {
	e.action, e.chunks = actChunks, slices.Clone(chunks)
}
