// Package sshtest provides an in-process fake CLI device reached over SSH, such
// as a router or switch, for testing clients that automate command lines.
//
// Use [NewServer] in tests and [Server.SetModes] to give it the prompts and
// modes of a device, or [NewUnstartedServer] to configure fields before
// [Server.Start]. The server has canned output, not a command parser: a line is
// looked up exactly as sent, so the test decides what the device knows.
//
// # Shell sessions
//
// A shell starts in the first mode passed to [Server.SetModes] (by default a
// single "exec" mode with prompt "device#") and prints [Server.Banner] and the
// mode's prompt. CR, LF, and CRLF each end a line. There is no line editing:
// every other byte, backspace included, is part of the line. Typed bytes,
// except passwords, are echoed unless [Server.SetEcho] turns that off. An empty
// line only prints the prompt again.
//
// A line prints the text set with [Server.SetOutput], moves to the mode named by
// [Mode.Next], or both. A line in neither prints [Server.UnknownOutput]. Moving
// to a mode later in the list passed to [Server.SetModes] asks for its
// [Mode.Password].
//
// # Exec requests
//
// Each exec request runs one command without echo, prompt, or modes, then
// reports [Exchange.ExitStatus], which is 0 by default, also for an unknown
// command.
//
// # Scope
//
// The server knows no vendor commands, command abbreviations, tab completion, or
// --More-- paging. It does not support public-key or keyboard-interactive login,
// SFTP, SCP, port forwarding, or Telnet. Use [Server.SetOnCommand] to compute
// output, change modes, or inject faults.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], assign a listener from wiretest.NewNet (via MustListen)
// or wiretest.NewPipeListener to [Server.Listener] before calling
// [Server.Start], and dial through wiretest.Net.DialContext or the listener's
// DialContext method.
package sshtest
