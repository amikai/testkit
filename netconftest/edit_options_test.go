package netconftest_test

import (
	"testing"

	"github.com/amikai/testkit/netconftest"
)

// An element in no namespace must be reported as such, not resolved into
// the base namespace that is the default inside <rpc-error>.
func TestBadElementNoNamespace(t *testing.T) {
	cases := []struct {
		name string
		rpc  string
	}{
		{
			"prefixed_rpc_unqualified_second_op",
			`<nc:rpc xmlns:nc="` + baseNS + `" message-id="1"><nc:get/><bogus/></nc:rpc>`,
		},
		{
			"default_ns_rpc_explicit_empty_ns_second_op",
			`<rpc xmlns="` + baseNS + `" message-id="1"><get/><bogus xmlns=""/></rpc>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			c.send(tc.rpc)
			got := parseReply(t, c.recv())
			got.err(t, "unknown-element")
			q := badElementQName(t, got.raw)
			if q.Space != "" || q.Local != "bogus" {
				t.Errorf("bad-element QName = %+v, want {Space:\"\" Local:\"bogus\"}; raw=%s", q, got.raw)
			}
		})
	}
}

// create-subscription errors name their parameters in the notification
// namespace.
func TestCreateSubscriptionBadElementNamespace(t *testing.T) {
	const notifNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	cases := []struct {
		name      string
		op        string
		wantTag   string
		wantLocal string
	}{
		{
			"duplicate_stream",
			`<create-subscription xmlns="` + notifNS + `"><stream>NETCONF</stream><stream>NETCONF</stream></create-subscription>`,
			"bad-element", "stream",
		},
		{
			"stopTime_without_startTime",
			`<create-subscription xmlns="` + notifNS + `"><stopTime>2020-01-01T00:00:00Z</stopTime></create-subscription>`,
			"missing-element", "startTime",
		},
		{
			"nested_stream",
			`<create-subscription xmlns="` + notifNS + `"><stream><x/></stream></create-subscription>`,
			"bad-element", "stream",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			got := c.rpc(tc.op)
			got.err(t, tc.wantTag)
			q := badElementQName(t, got.raw)
			if q.Space != notifNS || q.Local != tc.wantLocal {
				t.Errorf("bad-element QName = %+v, want {%s}%s; raw=%s", q, notifNS, tc.wantLocal, got.raw)
			}
		})
	}
}

// Without :validate, test-option is not a parameter at all, so it is
// reported as unknown before duplicates and target shape are checked.
func TestUnadvertisedTestOptionPrecedence(t *testing.T) {
	cases := []struct {
		name string
		op   string
	}{
		{
			"duplicate_test_option",
			`<edit-config><target><running/></target><test-option>set</test-option><test-option>test-only</test-option><config/></edit-config>`,
		},
		{
			"duplicate_config_plus_test_option",
			`<edit-config><target><running/></target><config/><config/><test-option>set</test-option></edit-config>`,
		},
		{
			"bad_target_plus_test_option",
			`<edit-config><target><running>bad</running></target><test-option>set</test-option><config/></edit-config>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewUnstartedServer()
			srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapWritableRunning}
			srv.Start()
			t.Cleanup(srv.Close)
			c := open(t, srv)
			r := c.rpc(tc.op)
			if len(r.Errors) != 1 || r.Errors[0].Tag != "unknown-element" {
				t.Errorf("got %s, want unknown-element", r.raw)
			}
		})
	}
}

// edit-config's option leaves accept only their RFC 6241 values, as text,
// and rollback-on-error only with its capability.
func TestEditConfigOptionValues(t *testing.T) {
	cases := []struct {
		name string
		op   string
	}{
		{"invalid_default_operation", `<edit-config><target><running/></target><default-operation>bogus</default-operation><config/></edit-config>`},
		{"nested_default_operation", `<edit-config><target><running/></target><default-operation><x/>merge</default-operation><config/></edit-config>`},
		{"invalid_test_option", `<edit-config><target><running/></target><test-option>bogus</test-option><config/></edit-config>`},
		{"nested_test_option", `<edit-config><target><running/></target><test-option><x/>set</test-option><config/></edit-config>`},
		{"invalid_error_option", `<edit-config><target><running/></target><error-option>bogus</error-option><config/></edit-config>`},
		{"nested_error_option", `<edit-config><target><running/></target><error-option><x/>stop-on-error</error-option><config/></edit-config>`},
		{"rollback_on_error_not_advertised", `<edit-config><target><running/></target><error-option>rollback-on-error</error-option><config/></edit-config>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(tc.op)
			if len(r.Errors) == 0 {
				t.Errorf("%s: got %s, want rpc-error", tc.name, r.raw)
			}
		})
	}
}

// Namespace URIs are compared after attribute-value normalization, so two
// prefixes whose URIs differ only by literal white space are the same
// namespace, as Expat and libxml2 treat them.
func TestNamespaceDeclarationNormalization(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	cfg := "<a xmlns=\"urn:x\" xmlns:p=\"urn:a\t\" xmlns:q=\"urn:a \" p:k=\"1\" q:k=\"2\"/>"
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><copy-config><target><running/></target><source><config>` + cfg + `</config></source></copy-config></rpc>`)
	r := parseReply(t, c.recv())
	if len(r.Errors) != 1 || r.Errors[0].Tag != "malformed-message" {
		t.Errorf("expected malformed-message for duplicate expanded attribute after XML 1.0 §3.3.3 normalization, got %s (running=%q)",
			r.raw, srv.Config(netconftest.Running))
	}
}
