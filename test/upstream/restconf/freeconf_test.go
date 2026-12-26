package restconf_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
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
    list interface {
      key "name";
      leaf name {
        type string;
      }
      leaf enabled {
        type boolean;
      }
    }
  }
}
`

const exampleModulesStateJSON = `{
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
}`

func exampleDeviceYPath() source.Opener {
	inline := func(name, ext string) (io.Reader, error) {
		if name == "example-device" && ext == ".yang" {
			return strings.NewReader(exampleDeviceYANG), nil
		}
		return nil, nil
	}
	return source.Any(inline, restconf.InternalYPath)
}

func TestFreeconfEditWithoutWithDefaultsCapability(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/freeconf/restconf (client/node.go:startEditMode), not reported yet: unconditionally sends ?with-defaults=trim without checking server capabilities")
	}

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		switch r.URL.Path {
		case "/restconf/data/ietf-yang-library:modules-state/module":
			_, _ = w.Write([]byte(`{"module":[{"name":"example-device","revision":"2026-01-01","namespace":"urn:example:device","conformance-type":"implement"}]}`))
		case "/restconf/data/ietf-yang-library:modules-state":
			_, _ = w.Write([]byte(exampleModulesStateJSON))
		case "/restconf/data/example-device:device":
			if r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"example-device:device":{"hostname":"edge-1"}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))

	cli := fcclient.Client{
		YangPath:  exampleDeviceYPath(),
		Complance: restconf.Strict,
	}
	dev, err := cli.NewDevice(srv.URL + "/restconf")
	require.NoError(t, err)
	t.Cleanup(dev.Close)

	b, err := dev.Browser("example-device")
	require.NoError(t, err)

	devSel, err := b.Root().Find("device")
	require.NoError(t, err)
	require.NotNil(t, devSel)
	defer devSel.Release()

	update := struct{ Hostname string }{Hostname: "edge-2"}
	err = devSel.UpsertFrom(&nodeutil.Node{Object: &update})
	require.NoError(t, err, "edit should not fail on servers that do not advertise the with-defaults capability")
}

func TestFreeconfStrictContainerGetUnwrapsRFC8040Wrapper(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/freeconf/restconf (client/node.go:jsonNode), not reported yet: Strict container GET does not unwrap RFC 8040 §4.3 resource wrapper")
	}

	srv := restconftest.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
		switch r.URL.Path {
		case "/restconf/data/ietf-yang-library:modules-state/module":
			_, _ = w.Write([]byte(`{"module":[{"name":"example-device","revision":"2026-01-01","namespace":"urn:example:device","conformance-type":"implement"}]}`))
		case "/restconf/data/ietf-yang-library:modules-state":
			_, _ = w.Write([]byte(exampleModulesStateJSON))
		case "/restconf/data/example-device:device":
			if r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"example-device:device":{"hostname":"edge-1"}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))

	cli := fcclient.Client{
		YangPath:  exampleDeviceYPath(),
		Complance: restconf.Strict,
	}
	dev, err := cli.NewDevice(srv.URL + "/restconf")
	require.NoError(t, err)
	t.Cleanup(dev.Close)

	b, err := dev.Browser("example-device")
	require.NoError(t, err)

	devSel, err := b.Root().Find("device")
	require.NoError(t, err)
	require.NotNil(t, devSel)
	defer devSel.Release()

	got, err := nodeutil.WriteJSON(devSel)
	require.NoError(t, err)
	assert.JSONEq(t, `{"hostname":"edge-1"}`, got)
}

func TestFreeconfListEntryDeleteSendsHTTPDelete(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in github.com/freeconf/restconf (client/node.go:OnNext), not reported yet: list entry Delete() ignores r.Delete and never issues HTTP DELETE")
	}

	var sawDelete atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/restconf/data/ietf-yang-library:modules-state/module":
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write([]byte(`{"module":[{"name":"example-device","revision":"2026-01-01","namespace":"urn:example:device","conformance-type":"implement"}]}`))
		case r.Method == http.MethodOptions:
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/restconf/data/example-device:device/interface=eth0":
			w.Header().Set("Content-Type", restconftest.MediaTypeJSON)
			_, _ = w.Write([]byte(`{"name":"eth0","enabled":true}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/restconf/data/example-device:device/interface=eth0":
			sawDelete.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected request: "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)

	cli := fcclient.Client{
		YangPath:  exampleDeviceYPath(),
		Complance: restconf.Strict,
	}
	dev, err := cli.NewDevice(srv.URL + "/restconf")
	require.NoError(t, err)
	t.Cleanup(dev.Close)

	b, err := dev.Browser("example-device")
	require.NoError(t, err)

	entrySel, err := b.Root().Find("device/interface=eth0")
	require.NoError(t, err)
	require.NotNil(t, entrySel)
	defer entrySel.Release()

	assert.NoError(t, entrySel.Delete())
	assert.True(t, sawDelete.Load(), "expected DELETE /restconf/data/example-device:device/interface=eth0 to be sent")
}
