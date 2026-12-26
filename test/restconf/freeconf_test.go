package restconf_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/freeconf/restconf"
	fcclient "github.com/freeconf/restconf/client"
	"github.com/freeconf/restconf/device"
	"github.com/freeconf/yang/fc"
	"github.com/freeconf/yang/node"
	"github.com/freeconf/yang/nodeutil"
	"github.com/freeconf/yang/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/amikai/testkit/restconftest"
)

const exampleDeviceYANG = `module example-device {
  namespace "urn:example:device";
  prefix ed;
  revision 2026-01-01;

  container device {
    leaf hostname {
      type string;
    }
    leaf uptime {
      type uint32;
      config false;
    }
    list interface {
      key "name";
      leaf name {
        type string;
      }
      leaf enabled {
        type boolean;
      }
      leaf oper-status {
        type string;
        config false;
      }
    }
  }

  rpc ping {
    input {
      leaf message {
        type string;
      }
    }
    output {
      leaf reply {
        type string;
      }
    }
  }

  rpc reset {
  }
}
`

func exampleDeviceYPath() source.Opener {
	inline := func(name, ext string) (io.Reader, error) {
		if name == "example-device" && ext == ".yang" {
			return strings.NewReader(exampleDeviceYANG), nil
		}
		return nil, nil
	}
	return source.Any(inline, restconf.InternalYPath)
}

// TestFreeconfStrictDiscoveryListReadAndRPC runs the freeconf/restconf client
// against a freeconf/restconf server mounted inside restconftest.NewTLSServer.
func TestFreeconfStrictDiscoveryListReadAndRPC(t *testing.T) {
	type iface struct {
		Name       string
		Enabled    bool
		OperStatus string
	}
	type devCfg struct {
		Hostname  string
		Uptime    uint32
		Interface []*iface
	}
	model := &struct{ Device *devCfg }{
		Device: &devCfg{
			Hostname: "edge-1",
			Uptime:   4200,
			Interface: []*iface{
				{Name: "eth0", Enabled: true, OperStatus: "up"},
				{Name: "eth1", Enabled: false, OperStatus: "down"},
			},
		},
	}

	var resetCalled bool
	dev := device.New(exampleDeviceYPath())
	require.NoError(t, dev.Add("example-device", &nodeutil.Node{
		Object: model,
		OnAction: func(_ *nodeutil.Node, r node.ActionRequest) (node.Node, error) {
			switch r.Meta.Ident() {
			case "ping":
				var in struct{ Message string }
				if r.Input != nil {
					if err := r.Input.UpsertInto(&nodeutil.Node{Object: &in}); err != nil {
						return nil, err
					}
				}
				if in.Message == "fail" {
					return nil, fc.BadRequestError
				}
				out := struct{ Reply string }{Reply: "pong:" + in.Message}
				return &nodeutil.Node{Object: &out}, nil
			case "reset":
				resetCalled = true
				return nil, nil
			}
			return nil, nil
		},
	}))

	srv := restconftest.NewTLSServer(t, restconf.NewHttpServe(dev))

	cli := fcclient.Client{
		YangPath:  exampleDeviceYPath(),
		Complance: restconf.Strict,
	}
	remoteDev, err := cli.NewDevice(srv.URL + "/restconf")
	require.NoError(t, err)
	t.Cleanup(remoteDev.Close)

	require.Contains(t, remoteDev.Modules(), "example-device")

	b, err := remoteDev.Browser("example-device")
	require.NoError(t, err)

	ifSel, err := b.Root().Find("device/interface")
	require.NoError(t, err)
	require.NotNil(t, ifSel)
	defer ifSel.Release()

	allJSON, err := nodeutil.WriteJSON(ifSel)
	require.NoError(t, err)
	assert.JSONEq(t, `{"interface":[
		{"name":"eth0","enabled":true,"oper-status":"up"},
		{"name":"eth1","enabled":false,"oper-status":"down"}
	]}`, allJSON)

	cfgSel, err := ifSel.Constrain("content=config")
	require.NoError(t, err)
	cfgJSON, err := nodeutil.WriteJSON(cfgSel)
	require.NoError(t, err)
	assert.JSONEq(t, `{"interface":[
		{"name":"eth0","enabled":true},
		{"name":"eth1","enabled":false}
	]}`, cfgJSON)

	pingSel, err := b.Root().Find("ping")
	require.NoError(t, err)
	pingReq := struct{ Message string }{Message: "hello"}
	outSel, err := pingSel.Action(&nodeutil.Node{Object: &pingReq})
	require.NoError(t, err)
	require.NotNil(t, outSel)

	var pingResp struct{ Reply string }
	require.NoError(t, outSel.UpsertInto(&nodeutil.Node{Object: &pingResp}))
	assert.Equal(t, "pong:hello", pingResp.Reply)

	failReq := struct{ Message string }{Message: "fail"}
	failOut, err := pingSel.Action(&nodeutil.Node{Object: &failReq})
	require.Error(t, err)
	assert.Nil(t, failOut)
	assert.Contains(t, err.Error(), "400")

	resetSel, err := b.Root().Find("reset")
	require.NoError(t, err)
	resetOut, err := resetSel.Action(nil)
	require.NoError(t, err)
	assert.Nil(t, resetOut)
	assert.True(t, resetCalled)

	reqs := srv.Requests()
	var sawDiscovery, sawListGet, sawPingOK, sawPingErr, sawResetRPC bool
	for _, r := range reqs {
		switch {
		case r.Method == http.MethodGet && r.Path == "/restconf/data/ietf-yang-library:modules-state/module":
			sawDiscovery = true
			assert.Equal(t, http.StatusOK, r.StatusCode)
		case r.Method == http.MethodGet && r.Path == "/restconf/data/example-device:device/interface":
			sawListGet = true
			assert.Equal(t, http.StatusOK, r.StatusCode)
			assert.Equal(t, []string{restconftest.MediaTypeJSON}, r.Headers["Accept"])
		case r.Method == http.MethodPost && r.Path == "/restconf/operations/example-device:ping" && r.StatusCode == http.StatusOK:
			sawPingOK = true
			var in map[string]any
			require.NoError(t, json.Unmarshal(r.Body, &in))
			assert.JSONEq(t, `{"example-device:input":{"message":"hello"}}`, string(r.Body))
		case r.Method == http.MethodPost && r.Path == "/restconf/operations/example-device:ping" && r.StatusCode == http.StatusBadRequest:
			sawPingErr = true
		case r.Method == http.MethodPost && r.Path == "/restconf/operations/example-device:reset":
			sawResetRPC = true
		}
	}
	assert.True(t, sawDiscovery, "expected GET ietf-yang-library:modules-state/module")
	assert.True(t, sawListGet, "expected GET example-device:device/interface")
	assert.True(t, sawPingOK, "expected successful POST /restconf/operations/example-device:ping")
	assert.True(t, sawPingErr, "expected 400 POST /restconf/operations/example-device:ping")
	assert.True(t, sawResetRPC, "expected POST /restconf/operations/example-device:reset")
}
