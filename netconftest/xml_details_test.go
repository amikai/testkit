package netconftest_test

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestProtocolErrorDetails(t *testing.T) {
	t.Run("missing_operation_error_info", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		got := c.rpc("").err(t, "missing-element")
		if got.Type != "protocol" || got.Info.Inner != "<bad-element>rpc</bad-element>" {
			t.Errorf("unexpected rpc-error: %+v", got)
		}
		c.rpc(`<get/>`).data(t)
	})
	t.Run("support_before_unknown", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer()
		srv.Capabilities = []string{netconftest.CapBase11}
		srv.Start()
		t.Cleanup(srv.Close)
		c := open(t, srv)
		c.rpc(`<commit><bogus/></commit>`).err(t, "operation-not-supported")
	})
}

func TestHelloRejectsRepeatedCapabilities(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := dial(t, srv)
	c.recv()
	caps := `<capabilities><capability>` + netconftest.CapBase10 + `</capability></capabilities>`
	c.send(`<hello xmlns="` + baseNS + `">` + caps + caps + `</hello>`)
	c.send(`<rpc xmlns="` + baseNS + `" message-id="1"><get/></rpc>`)
	raw, err := c.recvErr()
	if !errors.Is(err, io.EOF) || len(srv.Sessions()) != 0 {
		t.Errorf("reply = %q, err = %v, sessions = %+v; want EOF and no session for invalid hello", raw, err, srv.Sessions())
	}
}

func TestUnknownElementIdentifiesExpandedName(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	got := c.rpc(`<get/><ext:bogus xmlns:ext="urn:example:extra"/>`)
	got.err(t, "unknown-element")
	name := badElementQName(t, got.raw)
	if name.Space != "urn:example:extra" || name.Local != "bogus" {
		t.Errorf("bad-element QName = %v; want {urn:example:extra}bogus: %s", name, got.raw)
	}
}

func badElementQName(t *testing.T, raw string) xml.Name {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(raw))
	var scopes []map[string]string
	for {
		token, err := d.Token()
		if err != nil {
			t.Fatalf("missing bad-element: %v", err)
		}
		switch ele := token.(type) {
		case xml.StartElement:
			local := map[string]string{}
			for _, a := range ele.Attr {
				if a.Name.Space == "xmlns" {
					local[a.Name.Local] = a.Value
				}
				if a.Name.Space == "" && a.Name.Local == "xmlns" {
					local[""] = a.Value
				}
			}
			scopes = append(scopes, local)
			if ele.Name.Local != "bad-element" || ele.Name.Space != baseNS {
				continue
			}
			var value string
			if err := d.DecodeElement(&value, &ele); err != nil {
				t.Fatal(err)
			}
			name := strings.TrimSpace(value)
			prefix, uri := "", ""
			if p, n, ok := strings.Cut(name, ":"); ok {
				prefix, name = p, n
			}
			for i := len(scopes) - 1; i >= 0; i-- {
				if v, ok := scopes[i][prefix]; ok {
					uri = v
					break
				}
			}
			return xml.Name{Space: uri, Local: name}
		case xml.EndElement:
			scopes = scopes[:len(scopes)-1]
		}
	}
}
