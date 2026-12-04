//go:build darwin

package ntp_test

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/ntptest"
	"github.com/amikai/testkit/test/internal/clitest"
)

var (
	sntpDebugOffsetPattern   = regexp.MustCompile(`(?s)result:\s+0\s+\(Success\).*?offset:\s+[0-9A-Fa-f]+\.[0-9A-Fa-f]+\s+\(([-+]?[0-9]+(?:\.[0-9]+)?)\)`)
	sntpCompactOffsetPattern = regexp.MustCompile(`(?m)^([-+]?[0-9]+\.[0-9]+)\s+\+/-\s+`)
)

type loopbackOnlyConn struct {
	net.PacketConn
}

func (c loopbackOnlyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if udp, ok := addr.(*net.UDPAddr); ok && udp != nil && udp.IP.IsLoopback() {
			return n, addr, nil
		}
	}
}

func runSafeSNTP(t *testing.T, sntpPath string, args ...string) (out string, exitCode int, elapsed time.Duration) {
	t.Helper()
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-S", "-s", "-r", "-z":
			require.FailNowf(t, "disallowed sntp flag", "refusing to invoke sntp with flag %q", arg)
		case "-d", "127.0.0.1":
		case "-t", "-n":
			require.Less(t, i+1, len(args), "sntp flag %q missing value", arg)
			i++
			val, err := strconv.Atoi(args[i])
			require.NoError(t, err, "invalid value %q for sntp flag %q", args[i], arg)
			require.Greater(t, val, 0, "invalid value %q for sntp flag %q", args[i], arg)
		default:
			require.FailNowf(t, "disallowed sntp argument", "disallowed sntp argument %q", arg)
		}
	}

	start := time.Now()
	outBytes, err := (clitest.Cmd{Timeout: 10 * time.Second}).Output(t, sntpPath, args...)
	elapsed = time.Since(start)
	out = string(outBytes)

	if err == nil {
		return out, 0, elapsed
	}
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr, "exec %s %v failed:\n%s", sntpPath, args, out)
	return out, exitErr.ExitCode(), elapsed
}

func TestMacOSSNTPInterop(t *testing.T) {
	if os.Getenv("NTPTEST_SNTP") != "1" {
		t.Skip("set NTPTEST_SNTP=1 to run live macOS sntp interop tests")
	}
	sntpPath := os.Getenv("NTPTEST_SNTP_PATH")
	if sntpPath == "" {
		sntpPath = "/usr/bin/sntp"
	}
	if _, err := os.Stat(sntpPath); err != nil {
		t.Skipf("sntp binary %q not available: %v", sntpPath, err)
	}

	rawConn, err := net.ListenPacket("udp4", "0.0.0.0:123")
	if err != nil {
		if os.IsPermission(err) ||
			errors.Is(err, syscall.EACCES) ||
			errors.Is(err, syscall.EPERM) ||
			errors.Is(err, syscall.EADDRINUSE) {
			t.Skipf("cannot bind udp4 0.0.0.0:123: %v", err)
		}
		require.NoError(t, err, "listen udp4 0.0.0.0:123")
	}

	srv := ntptest.NewUnstartedServer()
	srv.Conn = loopbackOnlyConn{rawConn}
	srv.Start()
	defer srv.Close()

	require.Equal(t, "127.0.0.1:123", srv.Addr, "wildcard Addr")

	resetServer := func() {
		srv.SetOffset(0)
		srv.SetNetworkDelay(0, 0)
		srv.SetOnPacket(nil)
	}

	t.Run("offset_+5s", func(t *testing.T) {
		resetServer()
		srv.SetOffset(5 * time.Second)
		var mu sync.Mutex
		var firstBytes []byte
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			mu.Lock()
			firstBytes = append(firstBytes, ex.RequestRaw[0])
			mu.Unlock()
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-n", "5", "-t", "2", "127.0.0.1")
		require.Equal(t, 0, code, "output:\n%s", out)
		require.Contains(t, out, "result: 0 (Success)")
		matches := sntpDebugOffsetPattern.FindStringSubmatch(out)
		require.GreaterOrEqual(t, len(matches), 2, "could not parse offset:\n%s", out)
		offset, err := strconv.ParseFloat(matches[1], 64)
		require.NoError(t, err)
		assert.InDelta(t, 5.0, offset, 0.5)
		assert.EqualValues(t, 5, srv.RequestCount()-before)

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, firstBytes, 5)
		for i, b := range firstBytes {
			assert.Equal(t, byte(0x23), b, "req[%d] byte 0", i)
		}
	})

	t.Run("single_exchange_-n_1", func(t *testing.T) {
		resetServer()
		srv.SetOffset(5 * time.Second)
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-n", "1", "-t", "2", "127.0.0.1")
		require.Equal(t, 0, code, "output:\n%s", out)
		matches := sntpCompactOffsetPattern.FindStringSubmatch(out)
		require.GreaterOrEqual(t, len(matches), 2, "could not parse compact offset:\n%s", out)
		offset, err := strconv.ParseFloat(matches[1], 64)
		require.NoError(t, err)
		assert.InDelta(t, 5.0, offset, 0.5)
		assert.EqualValues(t, 1, srv.RequestCount()-before)
	})

	rejectCases := []struct {
		name      string
		hook      func(*ntptest.Exchange)
		wantMatch string
		lowerOut  bool
	}{
		{"kod_RATE", func(ex *ntptest.Exchange) { ex.Kiss("RATE") }, "Server not synchronized", false},
		{"leap_alarm", func(ex *ntptest.Exchange) { ex.Response.Leap = ntptest.LeapAlarm }, "header: e4", true},
		{"spoofed_origin", func(ex *ntptest.Exchange) { ex.Response.OriginTime ^= 1 }, "T1 mismatch", false},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			resetServer()
			srv.SetOnPacket(tc.hook)
			before := srv.RequestCount()

			out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
			assert.Equal(t, 69, code, "output:\n%s", out)
			assert.NotContains(t, out, "result: 6 (Timeout)")
			checkedOut := out
			if tc.lowerOut {
				checkedOut = strings.ToLower(out)
			}
			assert.Contains(t, checkedOut, tc.wantMatch)
			assert.GreaterOrEqual(t, srv.RequestCount()-before, int64(1))
		})
	}

	t.Run("stratum_16", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Response.Stratum = 16
		})

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		assert.Contains(t, out, "stratum: 10 (16)")
		assert.Contains(t, []int{0, 69}, code, "output:\n%s", out)
	})

	t.Run("drop_timeout", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Drop()
		})
		before := srv.RequestCount()

		out, code, elapsed := runSafeSNTP(t, sntpPath, "-n", "1", "-t", "1", "127.0.0.1")
		assert.Equal(t, 69, code, "output:\n%s", out)
		assert.GreaterOrEqual(t, elapsed, 500*time.Millisecond)
		assert.LessOrEqual(t, elapsed, 3*time.Second)
		assert.EqualValues(t, 1, srv.RequestCount()-before)
	})
}
