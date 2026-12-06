package netconftest_test

import (
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestMalformedDatastoreReportedBeforeSemanticChecks(t *testing.T) {
	cases := []struct {
		name, setup, op string
	}{
		{"same datastore with nested target", "", `<copy-config><target><running><unexpected/></running></target><source><running/></source></copy-config>`},
		{"same datastore with source mixed content", "", `<copy-config><target><running/></target><source>unexpected<running/></source></copy-config>`},
		{"deleting running with selector text", "", `<delete-config><target><running>unexpected</running></target></delete-config>`},
		{"source mixed content and locked target", `<lock><target><running/></target></lock>`, `<copy-config><target><running/></target><source>unexpected<candidate/></source></copy-config>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			if tc.setup != "" {
				open(t, srv).rpc(tc.setup).ok(t)
			}
			open(t, srv).rpc(tc.op).err(t, "bad-element")
		})
	}
}

func TestParameterShapeAndURLPlacement(t *testing.T) {
	t.Run("url_in_non_url_operations", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		for _, tc := range []struct{ name, op string }{
			{"get-config source url", `<get-config><source><url>file:///x</url></source></get-config>`},
			{"lock target url", `<lock><target><url>file:///x</url></target></lock>`},
			{"unlock target url", `<unlock><target><url>file:///x</url></target></unlock>`},
			{"edit-config target url", `<edit-config><target><url>file:///x</url></target><config/></edit-config>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := c.rpc(tc.op)
				if len(r.Errors) != 1 || r.Errors[0].Tag != "invalid-value" {
					t.Errorf("%s: got %s, want invalid-value", tc.name, r.raw)
				}
			})
		}
	})

	t.Run("datastoreRef_check_bypassed_before_semantic_checks", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		for _, tc := range []struct{ name, op string }{
			{"delete-config non-empty running", `<delete-config><target><running>unexpected</running></target></delete-config>`},
			{"delete-config text in target", `<delete-config><target>unexpected<running/></target></delete-config>`},
			{"copy-config non-empty same datastore", `<copy-config><target><running>unexpected</running></target><source><running/></source></copy-config>`},
			{"copy-config text in target same datastore", `<copy-config><target>unexpected<running/></target><source><running/></source></copy-config>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := c.rpc(tc.op)
				if len(r.Errors) != 1 || r.Errors[0].Tag != "bad-element" {
					t.Errorf("%s: got %s, want bad-element", tc.name, r.raw)
				}
			})
		}
	})

	t.Run("multiple_datastore_selectors_gets_missing_element", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<get-config><source><running/><candidate/></source></get-config>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "bad-element" {
			t.Errorf("multiple datastore selectors: got %s, want bad-element", r.raw)
		}
	})

	t.Run("create_subscription_stream_preserves_whitespace", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<create-subscription xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0"><stream> NETCONF </stream></create-subscription>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "invalid-value" {
			t.Errorf("<stream> NETCONF </stream>: got %s (Notify=%d), want invalid-value", r.raw, srv.Notify(`<e xmlns="urn:x"/>`))
		}
	})
}
