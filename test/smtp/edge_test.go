package smtp_test

import (
	"net"
	netsmtp "net/smtp"
	"net/textproto"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gomail "github.com/wneessen/go-mail"

	"github.com/amikai/testkit/smtptest"
)

func newSizedServer(t *testing.T, maxBytes int64) *smtptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		ln, err = net.Listen("tcp6", "[::1]:0")
	}
	require.NoError(t, err)
	srv := smtptest.NewUnstartedServer()
	srv.Listener = ln
	srv.MaxMessageSize = maxBytes
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func assertSMTPErrorCode(t *testing.T, err error, wantCode int) {
	t.Helper()
	require.Error(t, err)
	var se *smtp.SMTPError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, wantCode, se.Code)
}

func wrappedMessageWithinLineLimit(subject string, lines int) string {
	line := strings.Repeat("a", 64) + "\r\n"
	return "Subject: " + subject + "\r\n\r\n" + strings.Repeat(line, lines)
}

func TestRequireTLSEnforcement(t *testing.T) {
	t.Run("emersion_go_smtp", func(t *testing.T) {
		srv := smtptest.NewTestSTARTTLSServer(t)
		srv.SetRequireTLS(true)

		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		err = c.Mail(sender, nil)
		assertSMTPErrorCode(t, err, 530)
		assert.Zero(t, srv.Count())

		tlsClient, err := smtp.DialStartTLS(srv.Addr, srv.ClientTLSConfig())
		require.NoError(t, err)
		defer tlsClient.Close()
		require.NoError(t, tlsClient.SendMail(sender, []string{rcpt}, strings.NewReader(emersionData)))
		require.NoError(t, tlsClient.Quit())

		m := waitMessages(t, srv, 1)[0]
		assert.NotNil(t, m.TLS)
		assert.Equal(t, sender, m.From)
		assert.Equal(t, []string{rcpt}, m.To)
		assert.Equal(t, emersionData, string(m.Data))
	})

	// emersion/go-smtp keeps startTLS unexported on *smtp.Client, so use
	// net/smtp to exercise upgrading the same connection after a 530 rejection.
	t.Run("same_connection_upgrade", func(t *testing.T) {
		srv := smtptest.NewTestSTARTTLSServer(t)
		srv.SetRequireTLS(true)

		c, err := netsmtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		err = c.Mail(sender)
		require.Error(t, err)
		var tpe *textproto.Error
		require.ErrorAs(t, err, &tpe)
		assert.Equal(t, 530, tpe.Code)
		assert.Zero(t, srv.Count())

		require.NoError(t, c.StartTLS(srv.ClientTLSConfig()))
		require.NoError(t, c.Mail(sender))
		require.NoError(t, c.Rcpt(rcpt))
		w, err := c.Data()
		require.NoError(t, err)
		_, err = w.Write([]byte(emersionData))
		require.NoError(t, err)
		require.NoError(t, w.Close())
		require.NoError(t, c.Quit())

		m := waitMessages(t, srv, 1)[0]
		assert.NotNil(t, m.TLS)
		assert.Equal(t, sender, m.From)
		assert.Equal(t, []string{rcpt}, m.To)
		assert.Equal(t, emersionData, string(m.Data))
	})
}

func TestConnectionReuseRSET(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	c, err := smtp.Dial(srv.Addr)
	require.NoError(t, err)
	defer c.Close()

	const msg1 = "Subject: first\r\n\r\nfirst body\r\n"
	const msg2 = "Subject: second\r\n\r\nsecond body\r\n"

	require.NoError(t, c.SendMail(sender, []string{rcpt}, strings.NewReader(msg1)))
	require.NoError(t, c.Reset())

	require.NoError(t, c.Mail("aborted@example.com", nil))
	require.NoError(t, c.Rcpt("leaked@example.com", nil))
	require.NoError(t, c.Reset())

	require.NoError(t, c.SendMail("second@example.com", []string{"dest2@example.com"}, strings.NewReader(msg2)))
	require.NoError(t, c.Quit())

	msgs := waitMessages(t, srv, 2)
	assert.Equal(t, 2, srv.Count())
	assert.Equal(t, msgs[0].ConnID, msgs[1].ConnID)
	assert.Less(t, msgs[0].Seq, msgs[1].Seq)

	assert.Equal(t, sender, msgs[0].From)
	assert.Equal(t, []string{rcpt}, msgs[0].To)
	assert.Equal(t, msg1, string(msgs[0].Data))

	assert.Equal(t, "second@example.com", msgs[1].From)
	assert.Equal(t, []string{"dest2@example.com"}, msgs[1].To)
	assert.Equal(t, msg2, string(msgs[1].Data))
}

func TestNullReversePath(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	c, err := smtp.Dial(srv.Addr)
	require.NoError(t, err)
	defer c.Close()

	const bounceData = "Subject: Delivery Status Notification\r\n\r\nbounce body\r\n"
	require.NoError(t, c.SendMail("", []string{rcpt}, strings.NewReader(bounceData)))
	require.NoError(t, c.Quit())

	m := waitMessages(t, srv, 1)[0]
	assert.Empty(t, m.From)
	assert.Equal(t, []string{rcpt}, m.To)
	assert.Equal(t, bounceData, string(m.Data))
}

func TestMaxMessageSizeEnforcement(t *testing.T) {
	oversized := wrappedMessageWithinLineLimit("oversized", 32)
	require.Greater(t, len(oversized), 2048)

	t.Run("with_SIZE_param", func(t *testing.T) {
		srv := newSizedServer(t, 1024)
		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		require.NoError(t, c.Hello("client.test"))
		maxSize, ok := c.MaxMessageSize()
		assert.True(t, ok)
		assert.Equal(t, 1024, maxSize)

		err = c.Mail(sender, &smtp.MailOptions{Size: int64(len(oversized))})
		assertSMTPErrorCode(t, err, 552)
		assert.Zero(t, srv.Count())
	})

	t.Run("without_SIZE_param", func(t *testing.T) {
		srv := newSizedServer(t, 1024)
		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		err = c.SendMail(sender, []string{rcpt}, strings.NewReader(oversized))
		assertSMTPErrorCode(t, err, 552)
		assert.Zero(t, srv.Count())
	})
}

func TestGreeting421Rejection(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Stage == smtptest.StageGreeting {
			ex.Respond(421, "4.3.2 Service not available")
		}
	})

	c, err := smtp.Dial(srv.Addr)
	require.NoError(t, err)
	defer c.Close()

	err = c.Hello("client.test")
	assertSMTPErrorCode(t, err, 421)
	assert.Zero(t, srv.Count())
}

func TestMultiRecipientPartialRejection(t *testing.T) {
	srv := smtptest.NewTestServer(t)
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<"+goneRcpt+">") {
			ex.Respond(550, "5.1.1 User unknown")
		}
	})

	c, err := smtp.Dial(srv.Addr)
	require.NoError(t, err)
	defer c.Close()

	require.NoError(t, c.Mail(sender, nil))
	require.NoError(t, c.Rcpt(rcpt, nil))
	err = c.Rcpt(goneRcpt, nil)
	assertSMTPErrorCode(t, err, 550)

	w, err := c.Data()
	require.NoError(t, err)
	_, err = w.Write([]byte(emersionData))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.NoError(t, c.Quit())

	m := waitMessages(t, srv, 1)[0]
	assert.Equal(t, []string{rcpt}, m.To)
	assert.Equal(t, emersionData, string(m.Data))
}

func TestAuthRequirementAndCRAMMD5(t *testing.T) {
	t.Run("no_users_allows_unauthenticated", func(t *testing.T) {
		srv := smtptest.NewTestServer(t)
		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		require.NoError(t, c.SendMail(sender, []string{rcpt}, strings.NewReader(emersionData)))
		require.NoError(t, c.Quit())

		m := waitMessages(t, srv, 1)[0]
		assert.Empty(t, m.AuthUser)
		assert.Equal(t, emersionData, string(m.Data))
	})

	t.Run("users_set_rejects_unauthenticated", func(t *testing.T) {
		srv := newServer(t, smtptest.NewTestServer)
		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		err = c.SendMail(sender, []string{rcpt}, strings.NewReader(emersionData))
		assertSMTPErrorCode(t, err, 530)
		assert.Zero(t, srv.Count())
	})

	t.Run("cram_md5", func(t *testing.T) {
		skipCRAMMD5UnderFIPS(t)
		srv := newServer(t, smtptest.NewTestServer)
		msg := newGoMailMsg(t, rcpt)
		c := newGoMailClient(t, srv, gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthCramMD5))
		require.NoError(t, c.DialAndSend(msg))

		m := onlyMessage(t, srv)
		assert.Equal(t, user, m.AuthUser)
	})
}

func TestExtensionsInterop(t *testing.T) {
	t.Run("emersion_extensions_and_smtputf8", func(t *testing.T) {
		srv := smtptest.NewTestServer(t)
		c, err := smtp.Dial(srv.Addr)
		require.NoError(t, err)
		defer c.Close()

		for _, ext := range []string{"PIPELINING", "8BITMIME", "SMTPUTF8", "CHUNKING"} {
			ok, _ := c.Extension(ext)
			assert.True(t, ok, "missing EHLO extension %s", ext)
		}

		const (
			utf8From = "寄件者@例子.測試"
			utf8To   = "收件者@例子.測試"
			utf8Body = "Subject: 國際化互通測試\r\n\r\nHello SMTPUTF8\r\n"
		)
		require.NoError(t, c.SendMail(utf8From, []string{utf8To}, strings.NewReader(utf8Body)))
		require.NoError(t, c.Quit())

		m := waitMessages(t, srv, 1)[0]
		assert.Equal(t, utf8From, m.From)
		assert.Equal(t, []string{utf8To}, m.To)
		assert.Contains(t, m.MailParams, "SMTPUTF8")
		assert.Equal(t, utf8Body, string(m.Data))
	})

	t.Run("wneessen_gomail_negotiates_smtputf8", func(t *testing.T) {
		srv := newServer(t, smtptest.NewTestServer)
		msg := newGoMailMsg(t, rcpt)
		c := newGoMailClient(t, srv, gomail.WithTLSPolicy(gomail.NoTLS), gomail.WithSMTPAuth(gomail.SMTPAuthPlainNoEnc))
		require.NoError(t, c.DialAndSend(msg))

		m := onlyMessage(t, srv)
		assert.Contains(t, m.MailParams, "SMTPUTF8")
	})
}
