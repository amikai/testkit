package kafka_test

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/amikai/testkit/wiretest"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"github.com/stretchr/testify/assert"
)

// Dialer.DialContext documents "If the context expires before the connection is
// complete, an error is returned", and Dialer.Timeout bounds the same call. The
// SASL exchange is part of it, so a broker that accepts the connection but never
// answers must not block the caller for longer.
func TestKafkaGoDialSASLTimeout(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in segmentio/kafka-go v0.4.51, not reported yet: Dialer ignores its context and Timeout during SASL")
	}
	const timeout = 3 * time.Second
	for _, tt := range []struct {
		name          string
		dialerTimeout time.Duration
		ctxTimeout    time.Duration
	}{
		{name: "Dialer.Timeout", dialerTimeout: timeout, ctxTimeout: time.Hour},
		{name: "context", ctxTimeout: timeout},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ln := wiretest.NewPipeListener()
				defer ln.Close()
				hangUp := make(chan struct{})
				go func() {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						<-hangUp
						conn.Close()
					}()
					io.Copy(io.Discard, conn)
				}()

				dialer := &kafka.Dialer{
					Timeout:       tt.dialerTimeout,
					SASLMechanism: plain.Mechanism{Username: "user", Password: "secret"},
					DialFunc: func(ctx context.Context, network, addr string) (net.Conn, error) {
						return ln.DialContext(ctx, network, addr)
					},
				}
				ctx, cancel := context.WithTimeout(t.Context(), tt.ctxTimeout)
				defer cancel()
				done := make(chan error, 1)
				start := time.Now()
				go func() {
					_, err := dialer.DialContext(ctx, "tcp", "192.0.2.1:9092")
					done <- err
				}()

				select {
				case err := <-done:
					assert.Error(t, err)
					assert.Equal(t, timeout, time.Since(start))
				case <-time.After(10 * time.Minute):
					t.Errorf("DialContext still blocked after %v, want an error after %v", time.Since(start), timeout)
				}
				// Let a blocked dial end, so that the bubble can exit.
				close(hangUp)
			})
		})
	}
}
