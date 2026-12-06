package netconftest_test

import (
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestCommitDuplicateConfirmedCommitParameterIsUnknown(t *testing.T) {
	for _, param := range []string{
		`<confirmed/><confirmed/>`,
		`<confirm-timeout>60</confirm-timeout><confirm-timeout>30</confirm-timeout>`,
		`<persist>a</persist><persist>b</persist>`,
		`<persist-id>a</persist-id><persist-id>b</persist-id>`,
	} {
		t.Run(param, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)
			c := open(t, srv)
			r := c.rpc(`<commit>` + param + `</commit>`)
			if len(r.Errors) != 1 || r.Errors[0].Tag != "unknown-element" {
				t.Errorf("<commit>%s</commit>: got %s, want unknown-element", param, r.raw)
			}
		})
	}
}

func TestBuiltinOperationRejectsDirectCharacterData(t *testing.T) {
	t.Run("commit", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := open(t, srv)
		r := c.rpc(`<commit>unexpected</commit>`)
		r.err(t, "bad-element")
		if srv.Config(netconftest.Running) != runningCfg {
			t.Errorf("<commit>unexpected</commit> succeeded (%s) and committed running=%q", r.raw, srv.Config(netconftest.Running))
		}
	})

	t.Run("discard-changes", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		srv.SetConfig(netconftest.Running, runningCfg)
		srv.SetConfig(netconftest.Candidate, otherCfg)
		c := open(t, srv)
		r := c.rpc(`<discard-changes>unexpected</discard-changes>`)
		if len(r.Errors) == 0 {
			t.Errorf("<discard-changes>unexpected</discard-changes> succeeded (%s) and discarded candidate=%q", r.raw, srv.Config(netconftest.Candidate))
		}
	})

	t.Run("close-session", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<close-session>unexpected</close-session>`)
		if len(r.Errors) == 0 {
			t.Errorf("<close-session>unexpected</close-session> succeeded (%s)", r.raw)
		}
	})

	t.Run("lock", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<lock>unexpected<target><running/></target></lock>`)
		if len(r.Errors) == 0 {
			t.Errorf("<lock>unexpected<target><running/></target></lock> succeeded (%s)", r.raw)
		}
	})

	t.Run("kill-session", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		a, b := open(t, srv), open(t, srv)
		r := b.rpc(`<kill-session>unexpected<session-id>` + a.serverHello.SessionID + `</session-id></kill-session>`)
		if len(r.Errors) == 0 {
			t.Errorf("<kill-session> with direct text succeeded (%s) and killed session %s", r.raw, a.serverHello.SessionID)
		}
	})
}

func TestEditConfigRequiresContentAndValidateForTestOption(t *testing.T) {
	t.Run("missing_config_and_url", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		r := c.rpc(`<edit-config><target><running/></target></edit-config>`)
		if len(r.Errors) != 1 || r.Errors[0].Tag != "missing-element" {
			t.Errorf("edit-config without <config> or <url>: got %s, want missing-element", r.raw)
		}
	})

	t.Run("test_option_without_validate_capability", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer()
		srv.Capabilities = []string{netconftest.CapBase11, netconftest.CapWritableRunning}
		srv.Start()
		t.Cleanup(srv.Close)
		c := open(t, srv)
		c.rpc(`<edit-config><target><running/></target><test-option>test-then-set</test-option><config/></edit-config>`).
			err(t, "unknown-element")
	})
}
