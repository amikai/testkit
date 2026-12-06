package netconftest_test

import (
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestCommitRejectsUndefinedParameters(t *testing.T) {
	for _, tc := range []struct{ name, param string }{
		{"misspelled confirmed", `<confirmd/>`},
		{"unrelated source", `<source><candidate/></source>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)
			c := open(t, srv)
			r := c.rpc(`<commit>` + tc.param + `</commit>`)
			if len(r.Errors) != 1 || r.Errors[0].Tag != "unknown-element" {
				t.Errorf("expected unknown-element, got %s", r.raw)
			}
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Errorf("expected running to remain unchanged, got %s", got)
			}
		})
	}
}

func TestMessageIDLengthLimit(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	srv.SetConfig(netconftest.Candidate, otherCfg)
	c := open(t, srv)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="` + strings.Repeat("x", 4096) + `"><commit/></rpc>`)
	r := parseReply(t, c.recv())
	if len(r.Errors) == 0 {
		t.Errorf("4096-character message-id received a successful reply")
	}
	if got := srv.Config(netconftest.Running); got != runningCfg {
		t.Errorf("expected running to remain unchanged, got %s", got)
	}
}

func TestOperationCountErrorsAreProtocolErrors(t *testing.T) {
	for _, tc := range []struct{ name, op, tag string }{
		{"missing operation", "", "missing-element"},
		{"extra operation", "<get/><close-session/>", "unknown-element"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			got := c.rpc(tc.op).err(t, tc.tag)
			if got.Type != "protocol" {
				t.Errorf("error-type for %s = %q, want protocol", tc.tag, got.Type)
			}
			if got.Info.Inner == "" {
				t.Error("missing required bad-element in error-info")
			}
		})
	}
}

func TestBuiltinsRejectUndefinedParameters(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	srv.SetConfig(netconftest.Running, runningCfg)
	c := open(t, srv)
	for _, op := range []string{
		`<get-config><source><running/></source><target><running/></target></get-config>`,
		`<lock><target><running/></target><source><running/></source></lock>`,
		`<close-session><now/></close-session>`,
		`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><streams/></create-subscription>`,
	} {
		c.rpc(op).err(t, "unknown-element")
	}
	// Elements from other namespaces are extensions and pass through.
	got := c.rpc(`<get-config><source><running/></source><wd:with-defaults xmlns:wd="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">report-all</wd:with-defaults></get-config>`).data(t)
	if got != runningCfg {
		t.Errorf("get-config with an extension parameter = %q", got)
	}
}
