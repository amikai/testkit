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
	"syscall"
	"testing"
	"time"
)

var (
	sntpDebugOffsetPattern   = regexp.MustCompile(`(?s)result:\s+0\s+\(Success\).*?offset:\s+[0-9A-Fa-f]+\.[0-9A-Fa-f]+\s+\(([-+]?[0-9]+(?:\.[0-9]+)?)\)`)
	sntpCompactOffsetPattern = regexp.MustCompile(`(?m)^([-+]?[0-9]+\.[0-9]+)\s+\+/-\s+`)
)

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
			// In Apple's /usr/bin/sntp, -t sets the response timeout in seconds
			// and -n sets the number of DNS records/fetches per host argument
			// (for an IP literal like 127.0.0.1, -n 1 sends one request).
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

func waitForSettledRequests(t *testing.T, srv *Server, before int64, minCount int) []RecordedRequest {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		expectedTotal := srv.RequestCount() - before
		if expectedTotal >= int64(minCount) {
			reqs := srv.Requests()
			var recent []RecordedRequest
			settled := true
			for _, rec := range reqs {
				if rec.Seq > uint64(before) {
					recent = append(recent, rec)
					if rec.Verdict == VerdictPending {
						settled = false
						break
					}
				}
			}
			if settled && len(recent) >= minCount && int64(len(recent)) >= expectedTotal && int64(len(recent)) == srv.RequestCount()-before {
				return recent
			}
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out waiting for >=%d settled requests after seq %d (count=%d)", minCount, before, srv.RequestCount())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestMacOSSNTPInterop(t *testing.T) {
	if os.Getenv("NTPTEST_SNTP") != "1" {
		t.Skip("set NTPTEST_SNTP=1 to run live macOS sntp interop tests")
	}
	// Default strictly to Apple's /usr/bin/sntp rather than exec.LookPath("sntp"),
	// which can resolve to Homebrew's NTF sntp with incompatible flags.
	sntpPath := os.Getenv("NTPTEST_SNTP_PATH")
	if sntpPath == "" {
		sntpPath = "/usr/bin/sntp"
	}
	if _, err := os.Stat(sntpPath); err != nil {
		t.Skipf("sntp binary %q not available: %v", sntpPath, err)
	}

	// macOS allows non-root binding of udp4 0.0.0.0:123 while Server's built-in
	// wildcard loopback filter drops any non-loopback LAN datagrams.
	conn, err := net.ListenPacket("udp4", "0.0.0.0:123")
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
	srv.Conn = conn
	srv.Logf = t.Logf
	srv.Start()
	defer srv.Close()

	if srv.Addr != "127.0.0.1:123" || srv.Host() != "127.0.0.1" || srv.Port() != 123 {
		t.Fatalf("wildcard Addr/Host/Port = (%q, %q, %d), want (127.0.0.1:123, 127.0.0.1, 123)", srv.Addr, srv.Host(), srv.Port())
	}

	t.Run("offset_+5s", func(t *testing.T) {
		srv.Reset()
		srv.SetOffset(5 * time.Second)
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

		recent := waitForSettledRequests(t, srv, before, 5)
		if len(recent) != 5 {
			t.Fatalf("request delta = %d, want 5", len(recent))
		}
		for i, rec := range recent {
			wire, err := rec.Packet.MarshalBinary()
			if err != nil {
				t.Fatalf("req[%d] marshal: %v", i, err)
			}
			if wire[0] != 0x23 {
				t.Fatalf("req[%d] byte 0 = 0x%02x, want 0x23", i, wire[0])
			}
			if rec.Verdict != VerdictReplied {
				t.Fatalf("req[%d] verdict = %v, want replied", i, rec.Verdict)
			}
		}
	})

	t.Run("single_exchange_-n_1", func(t *testing.T) {
		srv.Reset()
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
		if recent := waitForSettledRequests(t, srv, before, 1); len(recent) != 1 || recent[0].Verdict != VerdictReplied {
			t.Fatalf("recent = %+v, want 1 VerdictReplied", recent)
		}
	})

	t.Run("kod_RATE", func(t *testing.T) {
		srv.Reset()
		srv.SetKissOfDeath("RATE")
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
		recent := waitForSettledRequests(t, srv, before, 1)
		for _, rec := range recent {
			if rec.Verdict != VerdictKissed {
				t.Fatalf("verdict = %v, want kissed", rec.Verdict)
			}
		}
	})

	t.Run("stratum_16", func(t *testing.T) {
		srv.Reset()
		srv.SetStratum(16)

		out, code, _ := runSafeSNTP(t, sntpPath, "-d", "-t", "2", "127.0.0.1")
		if !strings.Contains(out, "stratum: 10 (16)") {
			t.Fatalf("expected stratum 16 in sntp wire dump:\n%s", out)
		}
		// Apple's macOS 11+ simplified sntp checks LI==3 and stratum==0 rather
		// than rejecting stratum==16 alone; accept 0 (Apple sntp) or 69 (strict RFC 5905).
		if code != 0 && code != 69 {
			t.Fatalf("exit = %d, want 0 or 69\noutput:\n%s", code, out)
		}
	})

	t.Run("leap_alarm", func(t *testing.T) {
		srv.Reset()
		srv.SetLeap(LeapAlarm)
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
		recent := waitForSettledRequests(t, srv, before, 1)
		for _, rec := range recent {
			if rec.Verdict != VerdictReplied {
				t.Fatalf("verdict = %v, want replied", rec.Verdict)
			}
		}
	})

	t.Run("spoofed_origin", func(t *testing.T) {
		srv.Reset()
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
		recent := waitForSettledRequests(t, srv, before, 1)
		for _, rec := range recent {
			if rec.Verdict != VerdictReplied {
				t.Fatalf("verdict = %v, want replied", rec.Verdict)
			}
		}
	})

	t.Run("drop_timeout", func(t *testing.T) {
		srv.Reset()
		srv.SetDrop(true)
		before := srv.RequestCount()

		out, code, elapsed := runSafeSNTP(t, sntpPath, "-n", "1", "-t", "1", "127.0.0.1")
		if code != 69 {
			t.Fatalf("exit = %d, want 69\noutput:\n%s", code, out)
		}
		if elapsed < 500*time.Millisecond || elapsed > 3*time.Second {
			t.Fatalf("drop elapsed = %v, want ~1s", elapsed)
		}
		recent := waitForSettledRequests(t, srv, before, 1)
		if len(recent) != 1 || recent[0].Verdict != VerdictDropped {
			t.Fatalf("recent = %+v, want 1 VerdictDropped", recent)
		}
	})
}
