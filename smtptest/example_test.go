package smtptest_test

import (
	"context"
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/amikai/testkit/smtptest"
)

func ExampleNewServer() {
	srv := smtptest.NewServer()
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

func ExampleServer_SetOnExchange() {
	srv := smtptest.NewServer()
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
