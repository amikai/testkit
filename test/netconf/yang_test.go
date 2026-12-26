package netconf_test

import (
	"bytes"
	"encoding/xml"
	"strings"
	"sync"
	"testing"

	"github.com/freeconf/yang/node"
	"github.com/freeconf/yang/nodeutil"
	"github.com/freeconf/yang/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"nemith.io/netconf/rpc"

	"github.com/amikai/testkit/netconftest"
)

const netconfRouterYANG = `module example-router {
  namespace "urn:example:router";
  prefix er;
  revision 2026-01-01;

  container router {
    leaf hostname {
      type string {
        pattern "[a-z][a-z0-9-]*";
      }
    }
    leaf mtu {
      type uint16 {
        range "68..9000";
      }
    }
  }

  rpc ping {
    input {
      leaf target {
        type string;
      }
    }
    output {
      leaf reply {
        type string;
      }
    }
  }
}
`

type ncRouterModel struct {
	Router *ncRouterConfig
}

type ncRouterConfig struct {
	Hostname string
	Mtu      uint16
}

// TestNetconfWithFreeconfYangViaSetOnRPC verifies that netconftest.Server.SetOnRPC
// lets an external YANG parser validate <edit-config> payloads and handle custom
// YANG RPCs while leaving SSH, framing, locks, candidate/commit, and get-config
// to netconftest.
//
// Note: freeconf/yang's meta.Builder.Uses mutates package-global state during
// parser.LoadModule, so tests calling it do not use t.Parallel().
func TestNetconfWithFreeconfYangViaSetOnRPC(t *testing.T) {
	mod, err := parser.LoadModuleFromString(nil, netconfRouterYANG)
	require.NoError(t, err)

	var (
		mu      sync.Mutex
		candCfg = ncRouterConfig{Hostname: "r1", Mtu: 1500}
	)

	renderXML := func(cfg ncRouterConfig) string {
		m := &ncRouterModel{Router: &cfg}
		b := node.NewBrowser(mod, &nodeutil.Node{Object: m})
		var buf bytes.Buffer
		require.NoError(t, b.Root().InsertInto(nodeutil.NewXMLWtr(&buf).Node()))
		return buf.String()
	}

	srv := netconftest.NewUnstartedServer(t)
	srv.Capabilities = append(
		netconftest.DefaultCapabilities(),
		"urn:example:router?module=example-router&revision=2026-01-01",
	)
	srv.Start()
	srv.SetUser(user, pass)
	srv.SetConfig(netconftest.Running, renderXML(candCfg))

	srv.SetOnRPC(func(r *netconftest.Request) {
		switch {
		case r.Operation == "edit-config":
			var edit struct {
				Target struct {
					Running   *struct{} `xml:"running"`
					Candidate *struct{} `xml:"candidate"`
				} `xml:"target"`
				Config struct {
					Router struct {
						Hostname *string `xml:"hostname"`
						Mtu      *int    `xml:"mtu"`
					} `xml:"router"`
				} `xml:"config"`
			}
			if err := xml.Unmarshal(r.Body, &edit); err != nil {
				r.ReplyError(netconftest.RPCError{
					Type:    netconftest.ErrorTypeProtocol,
					Tag:     netconftest.ErrorTagMalformedMessage,
					Message: err.Error(),
				})
				return
			}
			target := netconftest.Running
			if edit.Target.Candidate != nil {
				target = netconftest.Candidate
			}

			// Build JSON patch object from XML edit and validate via freeconf/yang schema.
			patch := map[string]any{}
			if edit.Config.Router.Hostname != nil {
				patch["hostname"] = *edit.Config.Router.Hostname
			}
			if edit.Config.Router.Mtu != nil {
				patch["mtu"] = *edit.Config.Router.Mtu
			}
			inNode, err := nodeutil.ReadJSONValues(map[string]any{"router": patch})
			if err != nil {
				r.ReplyError(netconftest.RPCError{
					Type:    netconftest.ErrorTypeApplication,
					Tag:     netconftest.ErrorTagInvalidValue,
					Message: err.Error(),
				})
				return
			}

			mu.Lock()
			trial := candCfg
			b := node.NewBrowser(mod, &nodeutil.Node{Object: &ncRouterModel{Router: &trial}})
			if err := b.Root().UpdateFrom(inNode); err != nil {
				mu.Unlock()
				r.ReplyError(netconftest.RPCError{
					Type:    netconftest.ErrorTypeApplication,
					Tag:     netconftest.ErrorTagInvalidValue,
					Message: err.Error(),
				})
				return
			}
			candCfg = trial
			var out bytes.Buffer
			err = b.Root().InsertInto(nodeutil.NewXMLWtr(&out).Node())
			mu.Unlock()
			if err != nil {
				r.ReplyError(netconftest.RPCError{
					Type:    netconftest.ErrorTypeApplication,
					Tag:     netconftest.ErrorTagOperationFailed,
					Message: err.Error(),
				})
				return
			}

			srv.SetConfig(target, out.String())
			r.ReplyOK()

		case r.Operation == "ping" && r.Namespace == "urn:example:router":
			var in struct {
				Target string `xml:"target"`
			}
			if err := xml.Unmarshal(r.Body, &in); err != nil {
				r.ReplyError(netconftest.RPCError{
					Type:    netconftest.ErrorTypeProtocol,
					Tag:     netconftest.ErrorTagMalformedMessage,
					Message: err.Error(),
				})
				return
			}
			// Verify the RPC exists in the parsed YANG module before answering.
			if _, ok := mod.Actions()["ping"]; !ok {
				r.ReplyError(netconftest.RPCError{
					Type: netconftest.ErrorTypeApplication,
					Tag:  netconftest.ErrorTagOperationNotSupported,
				})
				return
			}
			r.Reply(`<reply xmlns="urn:example:router">pong:` + in.Target + `</reply>`)
		}
		// lock, unlock, commit, discard-changes, get-config fall through to built-in.
	})

	sess := dialNemith(t, srv)
	ctx := t.Context()

	assert.True(t, sess.ServerCaps().Has("urn:example:router?module=example-router&revision=2026-01-01"))

	// Invalid mtu (outside YANG range 68..9000) is rejected by freeconf/yang.
	err = rpc.EditConfig{
		Target: rpc.Candidate,
		Config: []byte(`<router xmlns="urn:example:router"><mtu>50</mtu></router>`),
	}.Call(ctx, sess)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid-value")

	// Valid edit to candidate -> built-in commit -> running reflects validated XML.
	require.NoError(t, rpc.Lock{Target: rpc.Candidate}.Call(ctx, sess))
	require.NoError(t, rpc.EditConfig{
		Target: rpc.Candidate,
		Config: []byte(`<router xmlns="urn:example:router"><hostname>edge-2</hostname><mtu>4096</mtu></router>`),
	}.Call(ctx, sess))
	require.NoError(t, rpc.Commit{}.Call(ctx, sess))
	require.NoError(t, rpc.Unlock{Target: rpc.Candidate}.Call(ctx, sess))

	running, err := rpc.GetConfig{Source: rpc.Running}.Call(ctx, sess)
	require.NoError(t, err)
	assert.Contains(t, string(running), "<hostname>edge-2</hostname>")
	assert.Contains(t, string(running), "<mtu>4096</mtu>")

	// Custom YANG RPC handled via SetOnRPC.
	type pingReq struct {
		XMLName xml.Name `xml:"urn:example:router ping"`
		Target  string   `xml:"target"`
	}
	var pingReply struct {
		Reply string `xml:"urn:example:router reply"`
	}
	require.NoError(t, sess.Exec(ctx, pingReq{Target: "192.0.2.1"}, &pingReply))
	assert.Equal(t, "pong:192.0.2.1", strings.TrimSpace(pingReply.Reply))
}
