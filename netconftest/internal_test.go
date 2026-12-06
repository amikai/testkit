package netconftest

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

type failingChannel struct {
	ssh.Channel
	closed bool
}

func (*failingChannel) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func (ch *failingChannel) Close() error {
	ch.closed = true
	return nil
}

func TestFailedNotificationWriteEndsSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ch := &failingChannel{}
	se := &session{
		srv: &Server{}, ch: ch, fr: newFramer(ch, ch), ctx: ctx, cancel: cancel,
		subscribed: true, notifWake: make(chan struct{}, 1),
	}
	if !se.queueNotificationLocked([]byte(`<event/>`)) {
		t.Fatal("notification not queued")
	}
	se.deliverNotifications()
	if !ch.closed || ctx.Err() == nil || se.queueNotificationLocked([]byte(`<event/>`)) {
		t.Errorf("after a failed write: channel closed = %v, ctx = %v; want closed and cancelled", ch.closed, ctx.Err())
	}
}

type connMeta struct{ ssh.ConnMetadata }

func (connMeta) User() string { return "admin" }

func TestPasswordAcceptedWithoutUsers(t *testing.T) {
	s := NewUnstartedServer()
	s.Start()
	defer s.Close()
	if _, err := s.sshConfig().PasswordCallback(connMeta{}, []byte("anything")); err != nil {
		t.Errorf("password rejected with no users registered: %v", err)
	}
	s.SetUser("admin", "right")
	if _, err := s.sshConfig().PasswordCallback(connMeta{}, []byte("wrong")); err == nil {
		t.Error("wrong password accepted once a user is registered")
	}
}

func TestReadEOMLimit(t *testing.T) {
	msg := append(bytes.Repeat([]byte("a"), maxMessageSize+1), eom...)
	if _, err := readEOM(bufio.NewReader(bytes.NewReader(msg))); !errors.Is(err, errMessageTooLarge) {
		t.Errorf("message of maxMessageSize+1 bytes: err = %v", err)
	}
	ok := append(bytes.Repeat([]byte("a"), 16), eom...)
	if _, err := readEOM(bufio.NewReader(bytes.NewReader(ok))); err != nil {
		t.Errorf("small message: %v", err)
	}
}
