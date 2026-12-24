package smtptest_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func Example() {
	srv := smtptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetUser("alice", "s3cret")

	auth := smtp.PlainAuth("", "alice", "s3cret", "127.0.0.1")
	body := "Subject: Welcome\r\n\r\nHello, Bob.\r\n"
	if err := smtp.SendMail(srv.Addr, auth, "alice@example.com", []string{"bob@example.com"}, []byte(body)); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		panic(err)
	}
	m := msgs[0]
	fmt.Println(m.AuthUser, m.From, m.To)
	fmt.Printf("%q\n", m.Data)
	// Output:
	// alice alice@example.com [bob@example.com]
	// "Subject: Welcome\r\n\r\nHello, Bob.\r\n"
}

func ExampleNewUnstartedServer_starttls() {
	srv := smtptest.NewUnstartedServer(nil)
	srv.TLS = &tls.Config{}
	srv.Start()
	defer srv.Close()
	srv.SetUser("alice", "s3cret")

	// Drive smtp.Client directly so StartTLS trusts the ephemeral loopback certificate.
	c, err := smtp.Dial(srv.Addr)
	if err != nil {
		panic(err)
	}
	defer c.Close()

	if err := c.StartTLS(srv.ClientTLSConfig()); err != nil {
		panic(err)
	}
	if err := c.Auth(smtp.PlainAuth("", "alice", "s3cret", "127.0.0.1")); err != nil {
		panic(err)
	}
	if err := c.Mail("alice@example.com"); err != nil {
		panic(err)
	}
	if err := c.Rcpt("bob@example.com"); err != nil {
		panic(err)
	}
	wc, err := c.Data()
	if err != nil {
		panic(err)
	}
	if _, err := wc.Write([]byte("Subject: TLS\r\n\r\nEncrypted.\r\n")); err != nil {
		panic(err)
	}
	if err := wc.Close(); err != nil {
		panic(err)
	}
	if err := c.Quit(); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	msgs, err := srv.Wait(ctx, 1)
	if err != nil {
		panic(err)
	}
	fmt.Println("tls:", msgs[0].TLS != nil, "user:", msgs[0].AuthUser, "to:", msgs[0].To)
	// Output:
	// tls: true user: alice to: [bob@example.com]
}

func ExampleServer_SetOnExchange() {
	srv := smtptest.NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		switch {
		case ex.Verb == "RCPT" && strings.Contains(ex.Arg, "<gone@"):
			ex.Respond(550, "5.1.1 Mailbox unavailable")
		case ex.Stage == smtptest.StageDataEnd:
			ex.Respond(451, "4.3.0 Try again later")
		}
	})

	err := smtp.SendMail(srv.Addr, nil, "a@example.com", []string{"gone@example.com"}, []byte("x\r\n"))
	fmt.Println(err)
	err = smtp.SendMail(srv.Addr, nil, "a@example.com", []string{"bob@example.com"}, []byte("x\r\n"))
	fmt.Println(err, srv.Count())
	// Output:
	// 550 "5.1.1 Mailbox unavailable"
	// 451 "4.3.0 Try again later" 0
}
