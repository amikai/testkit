package smtptest_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/smtp"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amikai/testkit/smtptest"
	"github.com/amikai/testkit/wiretest"
)

func assertSMTPImplicitMTLSRejected(t *testing.T, addr string, cfg *tls.Config) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	c, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			t.Fatalf("SMTP TLS dial timed out instead of rejecting handshake: %v", err)
		}
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	cli, cerr := smtp.NewClient(c, "localhost")
	if cerr == nil {
		_ = cli.Close()
		t.Fatal("expected SMTP mTLS greeting to be rejected, but NewClient succeeded")
	}
	var ne net.Error
	if errors.Is(cerr, os.ErrDeadlineExceeded) || (errors.As(cerr, &ne) && ne.Timeout()) {
		t.Fatalf("SMTP mTLS rejection timed out instead of failing handshake: %v", cerr)
	}
}

func TestSMTPMTLSCertPoolIssueClientCertAndSTARTTLS(t *testing.T) {
	t.Parallel()

	if smtptest.NewTestServer(t).CertPool() != nil {
		t.Fatal("plaintext SMTP server must return nil CertPool")
	}

	standalone := smtptest.NewMTLSServer()
	if standalone.CertPool() == nil {
		standalone.Close()
		t.Fatal("NewMTLSServer CertPool() returned nil")
	}
	standalone.Close()

	srv := smtptest.NewTestMTLSServer(t)
	var seenCNs []string
	var mu sync.Mutex
	srv.SetOnExchange(func(ex *smtptest.Exchange) {
		if ex.TLS && ex.TLSState != nil && len(ex.TLSState.PeerCertificates) > 0 {
			mu.Lock()
			seenCNs = append(seenCNs, ex.TLSState.PeerCertificates[0].Subject.CommonName)
			mu.Unlock()
			ex.TLSState.PeerCertificates[0].Subject.CommonName = "hook-mutated"
			ex.TLSState.PeerCertificates[0] = nil
		}
	})

	noCertCfg := srv.ClientTLSConfig()
	noCertCfg.Certificates = nil
	assertSMTPImplicitMTLSRejected(t, srv.Addr, noCertCfg)

	other := smtptest.NewTestMTLSServer(t)
	badCfg := srv.ClientTLSConfig()
	badCfg.Certificates = []tls.Certificate{other.IssueClientCert("mallory")}
	assertSMTPImplicitMTLSRejected(t, srv.Addr, badCfg)

	mailerCfg := srv.ClientTLSConfig()
	mailerCfg.Certificates = []tls.Certificate{srv.IssueClientCert("mailer-mtls")}
	conn, err := tls.Dial("tcp", srv.Addr, mailerCfg)
	if err != nil {
		t.Fatalf("tls.Dial(mailer-mtls): %v", err)
	}
	cli, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, cli, "a@example.com", "b@example.com", "mtls-helper\r\n")
	_ = cli.Quit()

	msgs, err := srv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if msgs[0].TLS == nil || len(msgs[0].TLS.PeerCertificates) != 1 || msgs[0].TLS.PeerCertificates[0].Subject.CommonName != "mailer-mtls" {
		t.Fatalf("Message.TLS PeerCertificates = %+v", msgs[0].TLS)
	}
	mu.Lock()
	gotCNs := slices.Clone(seenCNs)
	mu.Unlock()
	if len(gotCNs) == 0 || slices.ContainsFunc(gotCNs, func(s string) bool { return s != "mailer-mtls" }) {
		t.Fatalf("Exchange.TLSState CNs = %v, want all mailer-mtls", gotCNs)
	}

	stSrv := smtptest.NewUnstartedServer()
	stSrv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert}
	stSrv.Start()
	t.Cleanup(stSrv.Close)

	var preTLSStates, postTLSStates int
	var postCN string
	stSrv.SetOnExchange(func(ex *smtptest.Exchange) {
		mu.Lock()
		defer mu.Unlock()
		if !ex.TLS {
			if ex.TLSState != nil {
				t.Errorf("pre-STARTTLS Exchange.TLSState = %+v, want nil", ex.TLSState)
			}
			preTLSStates++
		} else {
			if ex.TLSState == nil || len(ex.TLSState.PeerCertificates) == 0 {
				t.Errorf("post-STARTTLS Exchange.TLSState missing PeerCertificates: %+v", ex.TLSState)
			} else {
				postCN = ex.TLSState.PeerCertificates[0].Subject.CommonName
			}
			postTLSStates++
		}
	})

	for _, rejectCfg := range []*tls.Config{
		func() *tls.Config {
			c := stSrv.ClientTLSConfig()
			c.Certificates = nil
			return c
		}(),
		func() *tls.Config {
			c := stSrv.ClientTLSConfig()
			c.Certificates = []tls.Certificate{other.IssueClientCert("untrusted-relay")}
			return c
		}(),
	} {
		cBad, err := smtp.Dial(stSrv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := cBad.StartTLS(rejectCfg); err == nil {
			if nerr := cBad.Noop(); nerr == nil {
				_ = cBad.Close()
				t.Fatal("expected STARTTLS mTLS with missing/untrusted cert to reject session")
			}
		}
		_ = cBad.Close()
	}

	cOK, err := smtp.Dial(stSrv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	stOKCfg := stSrv.ClientTLSConfig()
	stOKCfg.Certificates = []tls.Certificate{stSrv.IssueClientCert("starttls-relay")}
	if err := cOK.StartTLS(stOKCfg); err != nil {
		_ = cOK.Close()
		t.Fatalf("STARTTLS with issued client cert failed: %v", err)
	}
	deliver(t, cOK, "a@example.com", "b@example.com", "starttls-mtls\r\n")
	_ = cOK.Quit()

	stMsgs, err := stSrv.Wait(waitCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if stMsgs[0].TLS == nil || stMsgs[0].TLS.PeerCertificates[0].Subject.CommonName != "starttls-relay" {
		t.Fatalf("STARTTLS Message.TLS = %+v", stMsgs[0].TLS)
	}
	mu.Lock()
	gotPre, gotPost, gotPostCN := preTLSStates, postTLSStates, postCN
	mu.Unlock()
	if gotPre == 0 || gotPost == 0 || gotPostCN != "starttls-relay" {
		t.Fatalf("STARTTLS Exchange hooks: pre=%d post=%d postCN=%q", gotPre, gotPost, gotPostCN)
	}
}

type nilAddrSMTPListener struct {
	*wiretest.PipeListener
}

func (nilAddrSMTPListener) Addr() net.Addr { return nil }

func TestSMTPMTLSFailureTranscriptNilAddrOrderingAndPanicGuards(t *testing.T) {
	t.Parallel()

	ft := newFakeTB(t)
	tsrv := smtptest.NewTestMTLSServer(ft)
	conn, err := tls.Dial("tcp", tsrv.Addr, tsrv.ClientTLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	_ = cli.Noop()
	_ = cli.Quit()
	ft.Fail()
	ft.runCleanups()
	if !slices.ContainsFunc(ft.logged(), func(l string) bool { return strings.Contains(l, "NOOP") }) {
		t.Fatalf("expected NewTestMTLSServer failure transcript containing NOOP, got %v", ft.logged())
	}

	badLnSrv := smtptest.NewUnstartedServer()
	badLnSrv.Listener = nilAddrSMTPListener{PipeListener: wiretest.NewPipeListener()}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected StartTLS to panic on nil Listener.Addr()")
			}
		}()
		badLnSrv.StartTLS()
	}()
	if badLnSrv.Certificate() != nil || badLnSrv.CertPool() != nil || badLnSrv.ClientTLSConfig() != nil {
		t.Fatal("StartTLS panic on nil Listener.Addr() leaked generated PKI on unstarted Server")
	}

	customSrvCert, customSrvLeaf := makeSelfSignedCert(t)
	customLn := wiretest.NewPipeListener()
	customMTLS := smtptest.NewUnstartedServer()
	customMTLS.Listener = customLn
	customMTLS.TLS = &tls.Config{
		Certificates: []tls.Certificate{customSrvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	customMTLS.StartTLS()
	t.Cleanup(customMTLS.Close)

	if customMTLS.Certificate() != nil || customMTLS.CertPool() != nil || customMTLS.ClientTLSConfig() != nil {
		t.Fatal("custom server cert must return nil Certificate, CertPool, and ClientTLSConfig")
	}
	issued := customMTLS.IssueClientCert("custom-smtp-peer")
	rootPool := x509.NewCertPool()
	rootPool.AddCert(customSrvLeaf)
	raw, err := customLn.DialContext(t.Context(), "tcp", customMTLS.Addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		Certificates: []tls.Certificate{issued},
	})
	customCli, err := smtp.NewClient(tc, "localhost")
	if err != nil {
		_ = tc.Close()
		t.Fatalf("custom server cert + IssueClientCert smtp.NewClient failed: %v", err)
	}
	if err := customCli.Noop(); err != nil {
		_ = customCli.Close()
		t.Fatalf("custom server cert + IssueClientCert NOOP failed: %v", err)
	}
	if err := customCli.Quit(); err != nil {
		t.Fatalf("custom server cert + IssueClientCert QUIT failed: %v", err)
	}

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected IssueClientCert panic", name)
			}
		}()
		fn()
	}

	unstarted := smtptest.NewUnstartedServer()
	assertPanics("unstarted", func() { _ = unstarted.IssueClientCert("x") })

	plain := smtptest.NewTestServer(t)
	assertPanics("plaintext", func() { _ = plain.IssueClientCert("x") })

	oneWay := smtptest.NewTestTLSServer(t)
	assertPanics("one_way_tls", func() { _ = oneWay.IssueClientCert("x") })

	anyAuth := smtptest.NewUnstartedServer()
	anyAuth.Listener = wiretest.NewPipeListener()
	anyAuth.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	anyAuth.StartTLS()
	t.Cleanup(anyAuth.Close)
	assertPanics("require_any_client_cert", func() { _ = anyAuth.IssueClientCert("x") })

	customCA := smtptest.NewUnstartedServer()
	customCA.Listener = wiretest.NewPipeListener()
	customCA.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  rootPool,
	}
	customCA.StartTLS()
	t.Cleanup(customCA.Close)
	assertPanics("custom_client_cas", func() { _ = customCA.IssueClientCert("x") })
}
