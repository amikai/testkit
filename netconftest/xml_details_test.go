package netconftest_test

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestOperationTextDoesNotCommit(t *testing.T) {
	for _, body := range []string{"unexpected", "<![CDATA[unexpected]]>", "&#x61;"} {
		t.Run(body, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			srv.SetConfig(netconftest.Running, runningCfg)
			srv.SetConfig(netconftest.Candidate, otherCfg)
			c := open(t, srv)
			reply := c.rpc("<commit>" + body + "</commit>")
			reply.err(t, "bad-element")
			if srv.Config(netconftest.Running) != runningCfg {
				t.Errorf("got %s and running=%q; want rpc-error and unchanged running=%q", reply.raw, srv.Config(netconftest.Running), runningCfg)
			}
		})
	}
}

func TestMessageIDAttributeNormalization(t *testing.T) {
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	c.send("<rpc xmlns=\"" + baseNS + "\" message-id=\"x\t\r\ny&#xA;z\"><get/></rpc>")
	parseReply(t, c.recv()).data(t)
	rec := srv.RPCs()[0]
	if rec.MessageID != "x  y\nz" {
		t.Errorf("RPC.MessageID = %q; want %q under XML 1.0 section 3.3.3", rec.MessageID, "x  y\nz")
	}
}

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
	t.Run("namespace_and_unknown_before_duplicate", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		c.rpc(`<b:get-config xmlns:b="` + baseNS + `" xmlns:f="urn:foreign"><f:source/><b:source><b:running/></b:source><f:source/></b:get-config>`).data(t)
		got := c.rpc(`<get-config><filter/><filter/><boo/><source><running/></source></get-config>`).err(t, "unknown-element")
		if got.Type != "protocol" || got.Info.Inner != "<bad-element>boo</bad-element>" {
			t.Errorf("unexpected rpc-error: %+v", got)
		}
	})
	t.Run("support_before_unknown", func(t *testing.T) {
		srv := netconftest.NewUnstartedServer()
		srv.Capabilities = []string{netconftest.CapBase11}
		srv.Start()
		t.Cleanup(srv.Close)
		c := open(t, srv)
		c.rpc(`<commit><bogus/></commit>`).err(t, "operation-not-supported")
	})
	t.Run("unicode_and_error_info", func(t *testing.T) {
		srv := netconftest.NewTestServer(t)
		c := open(t, srv)
		for _, n := range []int{4095, 4096} {
			id := strings.Repeat("界", n)
			c.send(`<rpc xmlns="` + baseNS + `" message-id="` + id + `"><get/></rpc>`)
			reply := parseReply(t, c.recv())
			if reply.attr("message-id") != id {
				t.Fatalf("message-id not echoed at length %d", n)
			}
			if n == 4095 {
				reply.data(t)
				continue
			}
			got := reply.err(t, "bad-attribute")
			if got.Type != "rpc" || got.Info.Inner != "<bad-attribute>message-id</bad-attribute><bad-element>rpc</bad-element>" {
				t.Errorf("unexpected rpc-error: %+v", got)
			}
		}
		c.rpc(`<get/>`).data(t)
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
	const notificationNS = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	for _, tc := range []struct{ name, op, namespace, local string }{
		{"notification_parameter", `<create-subscription xmlns="` + notificationNS + `"><bogus/></create-subscription>`, notificationNS, "bogus"},
		{"second_operation", `<get/><ext:bogus xmlns:ext="urn:example:extra"/>`, "urn:example:extra", "bogus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			got := c.rpc(tc.op)
			got.err(t, "unknown-element")
			name := badElementQName(t, got.raw)
			if name.Space != tc.namespace || name.Local != tc.local {
				t.Errorf("bad-element QName = %v; want {%s}%s: %s", name, tc.namespace, tc.local, got.raw)
			}
		})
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
