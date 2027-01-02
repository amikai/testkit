package radiustest

import (
	"crypto/tls"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/antlion/wiretest"
)

func TestExchangeDelayPrepopulatedFromServerSetDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const secret = "prepop-secret"
		srv, cli := startMemServer(t, secret)
		srv.SetUser("alice", "pw")
		srv.SetDelay(100 * time.Millisecond)

		var sawInitial []time.Duration
		srv.SetOnPacket(func(ex *Exchange) {
			sawInitial = append(sawInitial, ex.Delay)
			switch ex.Request.Identifier {
			case 1:
				ex.Delay = 0
			case 2:
				ex.Delay = 40 * time.Millisecond
			case 3:
				ex.Delay += 50 * time.Millisecond
			case 4:
				ex.Delay = -time.Second
			}
		})

		reqAuth := [16]byte{9, 8, 7, 6}
		cases := []struct {
			id   uint8
			want time.Duration
		}{
			{1, 0},
			{2, 40 * time.Millisecond},
			{3, 150 * time.Millisecond},
			{4, 0},
		}
		buf := make([]byte, MaxPacketLength)
		for _, tc := range cases {
			wire := buildPAPWire(t, tc.id, reqAuth, secret, "alice", "pw")
			t0 := time.Now()
			if _, err := cli.Write(wire); err != nil {
				t.Fatal(err)
			}
			if _, err := cli.Read(buf); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(t0); got != tc.want {
				t.Fatalf("UDP id=%d elapsed = %v, want %v", tc.id, got, tc.want)
			}
		}
		for i, d := range sawInitial {
			if d != 100*time.Millisecond {
				t.Fatalf("UDP call %d initial ex.Delay = %v, want 100ms", i, d)
			}
		}
	})

	synctest.Test(t, func(t *testing.T) {
		const secret = "prepop-tcp-secret"
		ln := wiretest.NewPipeListener()
		srv := NewUnstartedServer(t)
		srv.Listener = ln
		srv.Secret = secret
		srv.SetUser("alice", "pw")
		srv.SetDelay(100 * time.Millisecond)

		var sawInitial []time.Duration
		srv.SetOnPacket(func(ex *Exchange) {
			sawInitial = append(sawInitial, ex.Delay)
			switch ex.Request.Identifier {
			case 1:
				ex.Delay = 0
			case 2:
				ex.Delay = 30 * time.Millisecond
			case 3:
				ex.Delay += 20 * time.Millisecond
			}
		})
		srv.Start()
		defer srv.Close()

		conn, err := srv.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		reqAuth := [16]byte{1, 3, 5, 7}
		for _, tc := range []struct {
			id   uint8
			want time.Duration
		}{
			{1, 0},
			{2, 30 * time.Millisecond},
			{3, 120 * time.Millisecond},
		} {
			wire := buildPAPWire(t, tc.id, reqAuth, secret, "alice", "pw")
			t0 := time.Now()
			if _, err := conn.Write(wire); err != nil {
				t.Fatal(err)
			}
			if _, err := ReadPacketStream(conn); err != nil {
				t.Fatal(err)
			}
			if got := time.Since(t0); got != tc.want {
				t.Fatalf("TCP id=%d elapsed = %v, want %v", tc.id, got, tc.want)
			}
		}
		for i, d := range sawInitial {
			if d != 100*time.Millisecond {
				t.Fatalf("TCP call %d initial ex.Delay = %v, want 100ms", i, d)
			}
		}
	})
}

func TestServerTLSMinVersionEnforcesTLS12(t *testing.T) {
	assertPanics := func(name string, cfg *tls.Config) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected Start panic for %s", name)
				}
			}()
			srv := NewUnstartedServer(t)
			srv.Listener = wiretest.NewPipeListener()
			srv.TLS = cfg
			srv.Start()
		})
	}

	assertPanics("min_tls10", &tls.Config{MinVersion: tls.VersionTLS10})
	assertPanics("min_tls11", &tls.Config{MinVersion: tls.VersionTLS11})
	assertPanics("max_tls11_default_min", &tls.Config{MaxVersion: tls.VersionTLS11})
	assertPanics("min_tls10_max_tls11", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	assertPanics("min_exceeds_max", &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12})

	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"default_zero", &tls.Config{}},
		{"min_tls12", &tls.Config{MinVersion: tls.VersionTLS12}},
		{"min_tls13", &tls.Config{MinVersion: tls.VersionTLS13}},
		{"tls12_to_tls13", &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewUnstartedServer(t)
			srv.Listener = wiretest.NewPipeListener()
			srv.TLS = tc.cfg
			srv.Start()
			srv.Close()
		})
	}
}
