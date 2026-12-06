package netconftest_test

import (
	"encoding/xml"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestCopyConfigURLSourceWithLockedTarget(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	owner, other := open(t, srv), open(t, srv)
	owner.rpc(`<lock><target><running/></target></lock>`).ok(t)
	other.rpc(`<copy-config><target><running/></target><source><url>file:///a</url></source></copy-config>`).
		err(t, "operation-not-supported")
}

func TestCopyConfigURLSourceWithReadOnlyTarget(t *testing.T) {
	srv := netconftest.NewUnstartedServer()
	srv.Capabilities = []string{netconftest.CapBase11}
	srv.Start()
	t.Cleanup(srv.Close)
	c := open(t, srv)
	c.rpc(`<copy-config><target><running/></target><source><url>file:///a</url></source></copy-config>`).
		err(t, "operation-not-supported")
}

func TestDatastoreSelectorMustBeEmpty(t *testing.T) {
	for _, tc := range []struct{ name, target string }{
		{"nested datastore selector", `<target><running><unexpected/></running></target>`},
		{"text in datastore selector", `<target><running>unexpected</running></target>`},
		{"text in target container", `<target>unexpected<running/></target>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			c := open(t, srv)
			r := c.rpc(`<copy-config>` + tc.target + `<source><config>` + otherCfg + `</config></source></copy-config>`)
			if len(r.Errors) != 1 {
				t.Errorf("invalid datastore selector must receive an rpc-error, got %s", r.raw)
			}
			if got := srv.Config(netconftest.Running); got != runningCfg {
				t.Errorf("malformed target changed running to %q, want %q", got, runningCfg)
			}
		})
	}
}

func TestReplayTimeParametersRejectChildren(t *testing.T) {
	for _, tc := range []struct{ name, params string }{
		{"startTime", `<startTime>2020-01-01T00:00:00Z<unexpected/></startTime>`},
		{"stopTime", `<startTime>2020-01-01T00:00:00Z</startTime><stopTime>2021-01-01T00:00:00Z<unexpected/></stopTime>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0">` + tc.params + `</create-subscription>`)
			r.err(t, "bad-element")
			want := xml.Name{Space: "urn:ietf:params:xml:ns:netconf:notification:1.0", Local: tc.name}
			if got := badElementQName(t, r.raw); got != want {
				t.Errorf("bad-element = %v, want %v", got, want)
			}
		})
	}
}
