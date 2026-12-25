package restconf_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/freeconf/restconf"
	fcclient "github.com/freeconf/restconf/client"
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

func TestFreeconfStrictDiscoveryListReadAndRPC(t *testing.T) {
	t.Parallel()

	srv := restconftest.NewTLSServer(t)

	srv.SetResource("ietf-yang-library:modules-state", []byte(`{
		"ietf-yang-library:modules-state": {
			"module-set-id": "1",
			"module": [
				{
					"name": "example-device",
					"revision": "2026-01-01",
					"namespace": "urn:example:device",
					"conformance-type": "implement"
				}
			]
		}
	}`))

	srv.SetResource("example-device:device", []byte(`{
		"example-device:device": {
			"hostname": "edge-1",
			"uptime": 4200,
			"interface": [
				{"name": "eth0", "enabled": true, "oper-status": "up"},
				{"name": "eth1", "enabled": false, "oper-status": "down"}
			]
		}
	}`))

	var resetCalled bool
	srv.SetOperation("example-device:ping", func(body []byte) ([]byte, error) {
		var in struct {
			Input struct {
				Message string `json:"message"`
			} `json:"example-device:input"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			return nil, &restconftest.Error{
				Status:       http.StatusBadRequest,
				ErrorType:    "protocol",
				ErrorTag:     "malformed-message",
				ErrorMessage: err.Error(),
			}
		}
		if in.Input.Message == "fail" {
			return nil, &restconftest.Error{
				Status:       http.StatusBadRequest,
				ErrorType:    "application",
				ErrorTag:     "invalid-value",
				ErrorMessage: "rejected by rpc",
			}
		}
		out, err := json.Marshal(map[string]any{
			"example-device:output": map[string]any{
				"reply": "pong:" + in.Input.Message,
			},
		})
		return out, err
	})
	srv.SetOperation("example-device:reset", func(body []byte) ([]byte, error) {
		resetCalled = true
		return nil, nil
	})

	cli := fcclient.Client{
		YangPath:  exampleDeviceYPath(),
		Complance: restconf.Strict,
	}
	dev, err := cli.NewDevice(srv.URL + "/restconf")
	require.NoError(t, err)
	t.Cleanup(dev.Close)

	require.Contains(t, dev.Modules(), "example-device")

	b, err := dev.Browser("example-device")
	require.NoError(t, err)

	// Note: freeconf/restconf/client only unwraps the target resource wrapper for lists
	// (JsonContainerReader.OnNext looks up the list name key); for containers and list
	// entries it expects FreeCONF's unwrapped JSON rather than RFC 8040 §4.3 wrapped JSON.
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
	assert.Contains(t, err.Error(), "rejected by rpc")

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
		case r.Method == "GET" && r.Path == "/restconf/data/ietf-yang-library:modules-state/module":
			sawDiscovery = true
			assert.Equal(t, http.StatusOK, r.StatusCode)
		case r.Method == "GET" && r.Path == "/restconf/data/example-device:device/interface":
			sawListGet = true
			assert.Equal(t, http.StatusOK, r.StatusCode)
			assert.Equal(t, []string{restconftest.MediaTypeJSON}, r.Headers["Accept"])
		case r.Method == "POST" && r.Path == "/restconf/operations/example-device:ping" && r.StatusCode == http.StatusOK:
			sawPingOK = true
			assert.Equal(t, []string{restconftest.MediaTypeJSON}, r.Headers["Content-Type"])
			assert.JSONEq(t, `{"example-device:input":{"message":"hello"}}`, string(r.Body))
		case r.Method == "POST" && r.Path == "/restconf/operations/example-device:ping" && r.StatusCode == http.StatusBadRequest:
			sawPingErr = true
			assert.JSONEq(t, `{"example-device:input":{"message":"fail"}}`, string(r.Body))
		case r.Method == "POST" && r.Path == "/restconf/operations/example-device:reset":
			sawResetRPC = true
			assert.Equal(t, http.StatusNoContent, r.StatusCode)
		}
	}
	assert.True(t, sawDiscovery, "expected GET ietf-yang-library:modules-state/module")
	assert.True(t, sawListGet, "expected GET example-device:device/interface")
	assert.True(t, sawPingOK, "expected successful POST /restconf/operations/example-device:ping")
	assert.True(t, sawPingErr, "expected 400 POST /restconf/operations/example-device:ping")
	assert.True(t, sawResetRPC, "expected POST /restconf/operations/example-device:reset")
}
