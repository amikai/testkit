//go:build darwin

package ntp_test

import (
	"errors"
	"net"
	"net/netip"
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

func isLoopbackAddr(addr net.Addr) bool {
	if udp, ok := addr.(*net.UDPAddr); ok && udp != nil {
		ap := udp.AddrPort()
		return ap.IsValid() && ap.Addr().Unmap().IsLoopback()
	}
	if addr == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return err == nil && ap.Addr().Unmap().IsLoopback()
}

// loopbackOnlyConn wraps a wildcard PacketConn so non-loopback LAN packets
// are silently discarded before reaching Server.
type loopbackOnlyConn struct {
	net.PacketConn
}

func (c loopbackOnlyConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if isLoopbackAddr(addr) {
			return n, addr, nil
		}
	}
}

func runSafeSNTP(t *testing.T, sntpPath string, args ...string) (out string, exitCode int, elapsed time.Duration) {
	t.Helper()
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-S", "-s":
			t.Fatalf("refusing to invoke sntp with clock-mutating flag %q", arg)
		case "-r":
			t.Fatalf("refusing to invoke sntp with reserved source-port flag %q", arg)
		case "-z":
			t.Fatalf("refusing to invoke sntp with state-dump file flag %q", arg)
		case "-d":
		case "-t", "-n":
			require.Less(t, i+1, len(args), "sntp flag %q missing value", arg)
			i++
			val, err := strconv.Atoi(args[i])
			require.NoError(t, err, "invalid value %q for sntp flag %q", args[i], arg)
			require.Greater(t, val, 0, "invalid value %q for sntp flag %q", args[i], arg)
		case "127.0.0.1":
		default:
			t.Fatalf("disallowed sntp argument %q", arg)
		}
	}

	start := time.Now()
	outBytes, err := clitest.Output(t, 10*time.Second, nil, nil, sntpPath, args...)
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
		clitest.Unavailable(t, "sntp binary %q not available: %v", sntpPath, err)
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

	t.Run("kod_RATE", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Kiss("RATE")
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		assert.Equal(t, 69, code, "output:\n%s", out)
		assert.NotContains(t, out, "result: 6 (Timeout)")
		assert.Contains(t, out, "Server not synchronized")
		assert.GreaterOrEqual(t, srv.RequestCount()-before, int64(1))
	})

	t.Run("stratum_16", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Response.Stratum = 16
		})

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		assert.Contains(t, out, "stratum: 10 (16)")
		assert.Contains(t, []int{0, 69}, code, "output:\n%s", out)
	})

	t.Run("leap_alarm", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Response.Leap = ntptest.LeapAlarm
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		assert.Equal(t, 69, code, "output:\n%s", out)
		assert.NotContains(t, out, "result: 6 (Timeout)")
		assert.Contains(t, strings.ToLower(out), "header: e4")
		assert.GreaterOrEqual(t, srv.RequestCount()-before, int64(1))
	})

	t.Run("spoofed_origin", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *ntptest.Exchange) {
			ex.Response.OriginTime ^= 1
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		assert.Equal(t, 69, code, "output:\n%s", out)
		assert.NotContains(t, out, "result: 6 (Timeout)")
		assert.Contains(t, out, "T1 mismatch")
		assert.GreaterOrEqual(t, srv.RequestCount()-before, int64(1))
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
