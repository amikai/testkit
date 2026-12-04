//go:build !windows && !plan9

package syslogtest_test

import (
	"context"
	"log/syslog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/amikai/testkit/syslogtest"
)

func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if len(dir)+32 <= 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "st-*")
	if err != nil {
		return dir
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func TestGoStdlibLogSyslogInterop(t *testing.T) {
	t.Run("UDP", func(t *testing.T) {
		srv := syslogtest.NewTestUDPServer(t)

		w, err := syslog.Dial("udp", srv.Addr, syslog.LOG_DAEMON|syslog.LOG_WARNING, "go-udp-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Warning("disk almost full"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Format != syslogtest.FormatRFC3164 || m.Facility != syslogtest.FacDaemon || m.Severity != syslogtest.SevWarning {
			t.Fatalf("unexpected header: %+v", m)
		}
		if m.AppName != "go-udp-app" || m.ProcID == "" || m.Msg != "disk almost full\n" {
			t.Fatalf("unexpected fields: app=%q proc=%q msg=%q", m.AppName, m.ProcID, m.Msg)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		srv := syslogtest.NewTestTCPServer(t)

		w, err := syslog.Dial("tcp", srv.Addr, syslog.LOG_LOCAL0|syslog.LOG_ERR, "go-tcp-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Err("upstream failed"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Framing != syslogtest.FramingNonTransparent || m.Facility != syslogtest.FacLocal0 || m.Severity != syslogtest.SevErr {
			t.Fatalf("unexpected header: %+v", m)
		}
		if m.AppName != "go-tcp-app" || m.Msg != "upstream failed" {
			t.Fatalf("unexpected fields: app=%q msg=%q", m.AppName, m.Msg)
		}
	})

	t.Run("Unixgram", func(t *testing.T) {
		sock := filepath.Join(shortSocketDir(t), "devlog.sock")
		pc, err := net.ListenPacket("unixgram", sock)
		if err != nil {
			t.Fatal(err)
		}
		srv := syslogtest.NewUnstartedServer()
		srv.PacketConn = pc
		srv.Start()
		defer srv.Close()

		w, err := syslog.Dial("unixgram", srv.Addr, syslog.LOG_USER|syslog.LOG_INFO, "go-unix-app")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		if err := w.Info("local socket log"); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		msgs, err := srv.Wait(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := msgs[0]
		if m.ParseErr != nil {
			t.Fatalf("ParseErr = %v (raw=%q)", m.ParseErr, m.Raw)
		}
		if m.Hostname != "" || m.AppName != "go-unix-app" || m.Msg != "local socket log\n" {
			t.Fatalf("unexpected fields: host=%q app=%q msg=%q", m.Hostname, m.AppName, m.Msg)
		}
	})
}
