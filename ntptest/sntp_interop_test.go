//go:build darwin

package ntptest

import (
	"context"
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
)

var (
	sntpDebugOffsetPattern   = regexp.MustCompile(`(?s)result:\s+0\s+\(Success\).*?offset:\s+[0-9A-Fa-f]+\.[0-9A-Fa-f]+\s+\(([-+]?[0-9]+(?:\.[0-9]+)?)\)`)
	sntpCompactOffsetPattern = regexp.MustCompile(`(?m)^([-+]?[0-9]+\.[0-9]+)\s+\+/-\s+`)
)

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
		if ap, ok := addrToAddrPort(addr); ok && ap.Addr().IsLoopback() {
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
			if i+1 >= len(args) {
				t.Fatalf("sntp flag %q missing value", arg)
			}
			i++
			val, err := strconv.Atoi(args[i])
			if err != nil || val <= 0 {
				t.Fatalf("invalid value %q for sntp flag %q", args[i], arg)
			}
		case "127.0.0.1":
		default:
			t.Fatalf("disallowed sntp argument %q", arg)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, sntpPath, args...)
	outBytes, err := cmd.CombinedOutput()
	elapsed = time.Since(start)
	out = string(outBytes)

	if err == nil {
		return out, 0, elapsed
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), elapsed
	}
	t.Fatalf("exec %s %v failed: %v\noutput:\n%s", sntpPath, args, err, out)
	return out, -1, elapsed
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
		t.Fatalf("listen udp4 0.0.0.0:123: %v", err)
	}

	srv := NewUnstartedServer()
	srv.Conn = loopbackOnlyConn{rawConn}
	srv.Start()
	defer srv.Close()

	if srv.Addr != "127.0.0.1:123" {
		t.Fatalf("wildcard Addr = %q, want 127.0.0.1:123", srv.Addr)
	}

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
		srv.SetOnPacket(func(ex *Exchange) {
			mu.Lock()
			firstBytes = append(firstBytes, ex.RequestRaw[0])
			mu.Unlock()
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-n", "5", "-t", "2", "127.0.0.1")
		if code != 0 {
			t.Fatalf("exit = %d, want 0\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "result: 0 (Success)") {
			t.Fatalf("missing success marker:\n%s", out)
		}
		matches := sntpDebugOffsetPattern.FindStringSubmatch(out)
		if len(matches) < 2 {
			t.Fatalf("could not parse offset:\n%s", out)
		}
		offset, err := strconv.ParseFloat(matches[1], 64)
		if err != nil || offset < 4.5 || offset > 5.5 {
			t.Fatalf("offset = %q (err=%v), want in [4.5, 5.5]", matches[1], err)
		}
		if got := srv.RequestCount() - before; got != 5 {
			t.Fatalf("request delta = %d, want 5", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(firstBytes) != 5 {
			t.Fatalf("observed %d requests, want 5", len(firstBytes))
		}
		for i, b := range firstBytes {
			if b != 0x23 {
				t.Fatalf("req[%d] byte 0 = 0x%02x, want 0x23", i, b)
			}
		}
	})

	t.Run("single_exchange_-n_1", func(t *testing.T) {
		resetServer()
		srv.SetOffset(5 * time.Second)
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-n", "1", "-t", "2", "127.0.0.1")
		if code != 0 {
			t.Fatalf("exit = %d, want 0\noutput:\n%s", code, out)
		}
		matches := sntpCompactOffsetPattern.FindStringSubmatch(out)
		if len(matches) < 2 {
			t.Fatalf("could not parse compact offset:\n%s", out)
		}
		offset, err := strconv.ParseFloat(matches[1], 64)
		if err != nil || offset < 4.5 || offset > 5.5 {
			t.Fatalf("offset = %q (err=%v), want in [4.5, 5.5]", matches[1], err)
		}
		if got := srv.RequestCount() - before; got != 1 {
			t.Fatalf("request delta = %d, want 1", got)
		}
	})

	t.Run("kod_RATE", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Kiss("RATE")
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		if code != 69 {
			t.Fatalf("exit = %d, want 69\noutput:\n%s", code, out)
		}
		if strings.Contains(out, "result: 6 (Timeout)") {
			t.Fatalf("sntp timed out instead of receiving KoD packet:\n%s", out)
		}
		if !strings.Contains(out, "Server not synchronized") {
			t.Fatalf("expected sntp to report KoD/unsynchronized server:\n%s", out)
		}
		if got := srv.RequestCount() - before; got < 1 {
			t.Fatalf("request delta = %d, want >= 1", got)
		}
	})

	t.Run("stratum_16", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Response.Stratum = 16
		})

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		if !strings.Contains(out, "stratum: 10 (16)") {
			t.Fatalf("expected stratum 16 in sntp wire dump:\n%s", out)
		}
		if code != 0 && code != 69 {
			t.Fatalf("exit = %d, want 0 or 69\noutput:\n%s", code, out)
		}
	})

	t.Run("leap_alarm", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Response.Leap = LeapAlarm
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		if code != 69 {
			t.Fatalf("exit = %d, want 69\noutput:\n%s", code, out)
		}
		if strings.Contains(out, "result: 6 (Timeout)") {
			t.Fatalf("sntp timed out instead of receiving LeapAlarm reply:\n%s", out)
		}
		if !strings.Contains(strings.ToLower(out), "header: e4") {
			t.Fatalf("expected LeapAlarm header 0xe4 in sntp debug output:\n%s", out)
		}
		if got := srv.RequestCount() - before; got < 1 {
			t.Fatalf("request delta = %d, want >= 1", got)
		}
	})

	t.Run("spoofed_origin", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Response.OriginTime ^= 1
		})
		before := srv.RequestCount()

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		if code != 69 {
			t.Fatalf("exit = %d, want 69\noutput:\n%s", code, out)
		}
		if strings.Contains(out, "result: 6 (Timeout)") {
			t.Fatalf("sntp timed out instead of rejecting spoofed OriginTime:\n%s", out)
		}
		if !strings.Contains(out, "T1 mismatch") {
			t.Fatalf("expected sntp to report T1 mismatch for spoofed OriginTime:\n%s", out)
		}
		if got := srv.RequestCount() - before; got < 1 {
			t.Fatalf("request delta = %d, want >= 1", got)
		}
	})

	t.Run("drop_timeout", func(t *testing.T) {
		resetServer()
		srv.SetOnPacket(func(ex *Exchange) {
			ex.Drop()
		})
		before := srv.RequestCount()

		out, code, elapsed := runSafeSNTP(t, sntpPath, "-n", "1", "-t", "1", "127.0.0.1")
		if code != 69 {
			t.Fatalf("exit = %d, want 69\noutput:\n%s", code, out)
		}
		if elapsed < 500*time.Millisecond || elapsed > 3*time.Second {
			t.Fatalf("drop elapsed = %v, want ~1s", elapsed)
		}
		if got := srv.RequestCount() - before; got != 1 {
			t.Fatalf("request delta = %d, want 1", got)
		}
	})
}
