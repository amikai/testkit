//go:build !windows

package ntp_test

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/test/internal/clitest"
)

var chronyOffsetPattern = regexp.MustCompile(`System clock wrong by ([+-]?[0-9]+(?:\.[0-9]+)?) seconds`)

type chronyOutcome uint8

const (
	chronyMeasured chronyOutcome = iota
	chronyRejected
)

type chronyClient struct {
	bin string
}

func newChronyClient(t *testing.T) chronyClient {
	t.Helper()
	return chronyClient{bin: clitest.LookPath(t, "chronyd")}
}

func dropLocale(key string) bool {
	return key == "LANG" || key == "LANGUAGE" || strings.HasPrefix(key, "LC_")
}

func (c chronyClient) queryWithDirectives(t *testing.T, addr string, timeoutSec, maxSamples int, serverSuffix string, extraDirectives ...string) (clitest.ExecResult, float64, bool) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	ip, err := netip.ParseAddr(host)
	require.NoError(t, err)

	ipFlag := "-4"
	if ip.Is6() {
		ipFlag = "-6"
	}

	serverLine := fmt.Sprintf("server %s port %s iburst maxsamples %d", host, port, maxSamples)
	if serverSuffix != "" {
		serverLine += " " + serverSuffix
	}

	args := []string{
		ipFlag,
		"-Q",
		"-U",
		"-x",
		"-d",
		"-f", "/dev/null",
		"-t", strconv.Itoa(timeoutSec),
	}
	args = append(args, extraDirectives...)
	args = append(args,
		serverLine,
		fmt.Sprintf("pidfile %s", filepath.Join(t.TempDir(), "chronyd.pid")),
		"cmdport 0",
	)

	res := (clitest.Cmd{
		Timeout: time.Duration(timeoutSec+10) * time.Second,
		Env:     clitest.Env(dropLocale, "LC_ALL=C"),
	}).Exec(t, c.bin, args...)

	if m := chronyOffsetPattern.FindStringSubmatch(res.Output); len(m) >= 2 {
		offset, err := strconv.ParseFloat(m[1], 64)
		require.NoError(t, err)
		return res, offset, true
	}
	return res, 0, false
}

func (c chronyClient) query(t *testing.T, addr string, timeoutSec, maxSamples int) (clitest.ExecResult, float64, bool) {
	t.Helper()
	return c.queryWithDirectives(t, addr, timeoutSec, maxSamples, "")
}

func TestChronyInterop(t *testing.T) {
	client := newChronyClient(t)
	era2036Target := time.Date(2036, 2, 8, 12, 0, 0, 0, time.UTC)

	const (
		asymmetricToServer   = 80 * time.Millisecond
		asymmetricToClient   = 20 * time.Millisecond
		asymmetricProcessing = 30 * time.Millisecond
	)

	chronyCases := []struct {
		name        string
		listen      func(*testing.T) net.PacketConn
		setup       func(*ntptest.Server)
		maxSamples  int
		timeoutSec  int
		outcome     chronyOutcome
		wantOffset  func() float64
		tolerance   float64
		minRequests int
		minElapsed  time.Duration
	}{
		{
			name:        "offset_+5s",
			setup:       func(s *ntptest.Server) { s.SetOffset(5 * time.Second) },
			maxSamples:  1,
			timeoutSec:  4,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return 5.0 },
			minRequests: 1,
		},
		{
			name:        "offset_-5s",
			setup:       func(s *ntptest.Server) { s.SetOffset(-5 * time.Second) },
			maxSamples:  1,
			timeoutSec:  4,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return -5.0 },
			minRequests: 1,
		},
		{
			name: "ipv6_loopback",
			listen: func(t *testing.T) net.PacketConn {
				conn, err := net.ListenPacket("udp6", "[::1]:0")
				if err != nil {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				return conn
			},
			setup:       func(s *ntptest.Server) { s.SetOffset(5 * time.Second) },
			maxSamples:  1,
			timeoutSec:  4,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return 5.0 },
			minRequests: 1,
		},
		{
			name:        "era_2036_rollover",
			setup:       func(s *ntptest.Server) { s.SetTime(era2036Target) },
			maxSamples:  1,
			timeoutSec:  4,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return time.Until(era2036Target).Seconds() },
			tolerance:   2.0,
			minRequests: 1,
		},
		{
			name:        "network_delay",
			setup:       func(s *ntptest.Server) { s.SetNetworkDelay(25*time.Millisecond, 35*time.Millisecond) },
			maxSamples:  2,
			timeoutSec:  5,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return 0.0 },
			minRequests: 2,
		},
		{
			name: "asymmetric_delay_and_processing",
			setup: func(s *ntptest.Server) {
				s.SetNetworkDelay(asymmetricToServer, asymmetricToClient)
				s.SetOnPacket(func(ex *ntptest.Exchange) {
					ex.ProcessingDelay = asymmetricProcessing
				})
			},
			maxSamples:  2,
			timeoutSec:  5,
			outcome:     chronyMeasured,
			wantOffset:  func() float64 { return ((asymmetricToServer - asymmetricToClient) / 2).Seconds() },
			tolerance:   0.012,
			minRequests: 2,
			minElapsed:  asymmetricToServer + asymmetricToClient + asymmetricProcessing,
		},
		{
			name: "kod_RATE",
			setup: func(s *ntptest.Server) {
				s.SetOnPacket(func(ex *ntptest.Exchange) { ex.Kiss("RATE") })
			},
			maxSamples:  1,
			timeoutSec:  2,
			outcome:     chronyRejected,
			minRequests: 1,
		},
		{
			name: "leap_alarm",
			setup: func(s *ntptest.Server) {
				s.SetOnPacket(func(ex *ntptest.Exchange) { ex.Response.Leap = ntptest.LeapAlarm })
			},
			maxSamples:  1,
			timeoutSec:  2,
			outcome:     chronyRejected,
			minRequests: 1,
		},
		{
			name: "stratum_16",
			setup: func(s *ntptest.Server) {
				s.SetOnPacket(func(ex *ntptest.Exchange) { ex.Response.Stratum = 16 })
			},
			maxSamples:  1,
			timeoutSec:  2,
			outcome:     chronyRejected,
			minRequests: 1,
		},
		{
			name: "spoofed_origin",
			setup: func(s *ntptest.Server) {
				s.SetOnPacket(func(ex *ntptest.Exchange) { ex.Response.OriginTime ^= 1 })
			},
			maxSamples:  1,
			timeoutSec:  2,
			outcome:     chronyRejected,
			minRequests: 1,
		},
		{
			name: "drop_timeout",
			setup: func(s *ntptest.Server) {
				s.SetOnPacket(func(ex *ntptest.Exchange) { ex.Drop() })
			},
			maxSamples:  1,
			timeoutSec:  2,
			outcome:     chronyRejected,
			minRequests: 1,
			minElapsed:  1500 * time.Millisecond,
		},
	}

	for _, tc := range chronyCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.outcome == chronyRejected {
				t.Parallel()
			}
			var srv *ntptest.Server
			if tc.listen != nil {
				srv = ntptest.NewUnstartedServer()
				srv.Conn = tc.listen(t)
				srv.Start()
				t.Cleanup(srv.Close)
			} else {
				srv = ntptest.NewTestServer(t)
			}
			if tc.setup != nil {
				tc.setup(srv)
			}

			res, offset, hasOffset := client.query(t, srv.Addr, tc.timeoutSec, tc.maxSamples)
			switch tc.outcome {
			case chronyMeasured:
				require.Equal(t, 0, res.ExitCode, "output:\n%s", res.Output)
				require.True(t, hasOffset, "missing clock offset in chronyd output:\n%s", res.Output)
				tol := tc.tolerance
				if tol == 0 {
					tol = 0.5
				}
				assert.InDelta(t, tc.wantOffset(), offset, tol, "output:\n%s", res.Output)
			case chronyRejected:
				assert.False(t, hasOffset, "unexpected clock offset in chronyd output:\n%s", res.Output)
				assert.True(t, strings.Contains(res.Output, "No suitable source") || res.ExitCode != 0,
					"expected chronyd rejection, exit=%d output:\n%s", res.ExitCode, res.Output)
			}
			if tc.minRequests > 0 {
				assert.GreaterOrEqual(t, srv.RequestCount(), tc.minRequests)
			}
			if tc.minElapsed > 0 {
				assert.GreaterOrEqual(t, res.Elapsed, tc.minElapsed)
			}
		})
	}

	t.Run("symmetric_key_auth", func(t *testing.T) {
		sha1Secret := []byte("chrony-sha1-key-1234")
		aes128Secret := []byte("0123456789abcdef")

		keysPath := filepath.Join(t.TempDir(), "chrony.keys")
		keysContent := fmt.Sprintf(
			"1 SHA1 HEX:%s\n2 AES128 HEX:%s\n3 SHA1 HEX:%s\n",
			strings.ToUpper(hex.EncodeToString(sha1Secret)),
			strings.ToUpper(hex.EncodeToString(aes128Secret)),
			strings.ToUpper(hex.EncodeToString([]byte("wrong-chrony-secret!"))),
		)
		require.NoError(t, os.WriteFile(keysPath, []byte(keysContent), 0o600))

		srv := ntptest.NewTestServer(t)
		srv.SetOffset(4 * time.Second)
		srv.SetRequireAuth(true)
		srv.SetKey(1, ntptest.AuthSHA1, sha1Secret)
		srv.SetKey(2, ntptest.AuthAES128, aes128Secret)
		srv.SetKey(3, ntptest.AuthSHA1, sha1Secret)

		for _, keyID := range []int{1, 2} {
			res, offset, hasOffset := client.queryWithDirectives(
				t, srv.Addr, 4, 1,
				fmt.Sprintf("key %d", keyID),
				"keyfile "+keysPath,
			)
			require.Equal(t, 0, res.ExitCode, "key %d output:\n%s", keyID, res.Output)
			require.True(t, hasOffset, "key %d missing offset:\n%s", keyID, res.Output)
			assert.InDelta(t, 4.0, offset, 0.5)
		}

		res, _, hasOffset := client.queryWithDirectives(
			t, srv.Addr, 2, 1,
			"key 3",
			"keyfile "+keysPath,
		)
		assert.False(t, hasOffset, "expected chronyd to reject mismatched key 3:\n%s", res.Output)
	})
}
