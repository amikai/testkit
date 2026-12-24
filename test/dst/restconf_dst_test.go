package dst_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/amikai/testkit/restconftest"
	"github.com/amikai/testkit/wiretest"
)

type restconfSimResult struct {
	httpReqs     int
	httpsReqs    int
	netStats     wiretest.StreamStats
	httpStats    wiretest.StreamStats
	httpsStats   wiretest.StreamStats
	stateSummary string
	trace        []string
}

type restconfSlotDoc struct {
	GenA int `json:"gen_a"`
	GenB int `json:"gen_b"`
	Seq  int `json:"seq"`
}

type restconfVerifyOutputJSON struct {
	Output struct {
		GenA int `json:"gen_a"`
		GenB int `json:"gen_b"`
	} `json:"ietf-restconf:output"`
}

type restconfVerifyOutputXML struct {
	XMLName xml.Name `xml:"urn:example output"`
	GenA    int      `xml:"urn:example gen_a"`
	GenB    int      `xml:"urn:example gen_b"`
}

type restconfDSTClient struct {
	id         int
	slot       int
	useTLS     bool
	useBearer  bool
	useXML     bool
	rng        *rand.Rand
	rawPipe    *wiretest.PipeConn
	conn       net.Conn
	br         *bufio.Reader
	opSeq      int
	ephemSeq   int
	maxSeenGen int
	reconnects int
}

func (c *restconfDSTClient) acceptMediaType() string {
	if c.useXML {
		return restconftest.MediaTypeXML
	}
	return restconftest.MediaTypeJSON
}

func (c *restconfDSTClient) resetConn() {
	if c.rawPipe != nil {
		// Discard unread buffered bytes so an abandoned segmented connection cannot
		// finish delivering a partial ClientHello or HTTP request asynchronously.
		_ = c.rawPipe.Reset()
		c.rawPipe = nil
	}
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.br = nil
}

func summarizeRestconfServer(label string, srv *restconftest.Server) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s:", label)
	for slot := range 2 {
		key := fmt.Sprintf("example:slot=%d", slot)
		raw, ok := srv.Resource(key)
		fmt.Fprintf(&b, "|%s=%t:%s", key, ok, string(raw))
	}
	opRaw, opOK := srv.DatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state")
	fmt.Fprintf(&b, "|op=%t:%s", opOK, string(opRaw))
	reqs := srv.Requests()
	fmt.Fprintf(&b, "|reqs=%d", len(reqs))
	for _, r := range reqs {
		fmt.Fprintf(&b, ",%d:%s:%s:%d:%t", r.Seq, r.Method, r.Path, r.StatusCode, r.Authenticated)
	}
	return b.String()
}

func verifyRestconfServerInvariants(t *testing.T, label string, srv *restconftest.Server, maxGen int) {
	t.Helper()
	const wantOperational = `{"ro":true,"clock":"utc"}`

	opRaw, ok := srv.DatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state")
	if !ok || string(opRaw) != wantOperational {
		t.Fatalf("%s operational datastore mutated: ok=%v body=%q", label, ok, string(opRaw))
	}

	for slot := range 2 {
		key := fmt.Sprintf("example:slot=%d", slot)
		raw, ok := srv.Resource(key)
		if !ok {
			t.Fatalf("%s missing %s", label, key)
		}
		var doc restconfSlotDoc
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s %s invalid JSON %q: %v", label, key, string(raw), err)
		}
		if doc.GenA != doc.GenB || doc.GenA < 1 || doc.GenA > maxGen || doc.Seq < 0 {
			t.Fatalf("%s %s torn or out-of-range state: %+v (maxGen=%d)", label, key, doc, maxGen)
		}
	}
}

func runRestconfDST(t *testing.T, seed uint64, steps int) restconfSimResult {
	t.Helper()
	var res restconfSimResult
	cert, pool := deterministicLoopbackTLS()

	synctest.Test(t, func(t *testing.T) {
		epoch := time.Now()
		const operationalSeed = `{"ro":true,"clock":"utc"}`
		const initialSlotJSON = `{"gen_a":1,"gen_b":1,"seq":0}`

		vnet := wiretest.NewNet(seed)
		defer vnet.Close()
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:          time.Millisecond,
			MaxDelay:          4 * time.Millisecond,
			MaxJitter:         2 * time.Millisecond,
			MinSegment:        1,
			MaxSegment:        48,
			DisconnectRate:    0.35,
			MinDisconnectByte: 8,
			MaxDisconnectByte: 512,
			ResetRate:         0.50,
			Direction:         wiretest.DirInbound,
		})

		httpLn := vnet.MustListen("tcp", "127.0.0.1:8080")
		httpSrv := restconftest.NewUnstartedServer(t)
		httpSrv.Listener = httpLn

		httpsLn := vnet.MustListen("tcp", "127.0.0.1:8443")
		tlsSrvRng := rand.New(rand.NewPCG(seed, 0x8040))
		httpsSrv := restconftest.NewUnstartedServer(t)
		httpsSrv.Listener = httpsLn
		// SessionTicketsDisabled avoids post-handshake NewSessionTicket draws from tlsSrvRng.
		httpsSrv.TLS = &tls.Config{
			Certificates:           []tls.Certificate{cert},
			SessionTicketsDisabled: true,
			MinVersion:             tls.VersionTLS13,
			MaxVersion:             tls.VersionTLS13,
			CurvePreferences:       []tls.CurveID{tls.X25519},
			Rand:                   &pcgReader{rng: tlsSrvRng},
		}

		var currentGen atomic.Int64
		currentGen.Store(1)

		verifyGenRPC := func(body []byte) ([]byte, int, *restconftest.Error) {
			g := int(currentGen.Load())
			trimmed := bytes.TrimSpace(body)
			if len(trimmed) > 0 && trimmed[0] == '<' {
				out := fmt.Sprintf(`<output xmlns="urn:example"><gen_a>%d</gen_a><gen_b>%d</gen_b></output>`, g, g)
				return []byte(out), http.StatusOK, nil
			}
			out := fmt.Sprintf(`{"ietf-restconf:output":{"gen_a":%d,"gen_b":%d}}`, g, g)
			return []byte(out), http.StatusOK, nil
		}

		for _, s := range []*restconftest.Server{httpSrv, httpsSrv} {
			s.SetDatastoreResource(restconftest.DatastoreOperational, "ietf-system:system-state", []byte(operationalSeed))
			s.SetResource("example:slot=0", []byte(initialSlotJSON))
			s.SetResource("example:slot=1", []byte(initialSlotJSON))
			s.SetOperation("example:verify-gen", verifyGenRPC)
		}

		activeGen := 1
		applyGeneration := func(gen int) {
			currentGen.Store(int64(gen))
			pw := fmt.Sprintf("pw-g%d", gen)
			tok := fmt.Sprintf("tok-g%d", gen)
			for _, s := range []*restconftest.Server{httpSrv, httpsSrv} {
				s.SetUser("ops", pw)
				s.SetToken(tok)
			}
		}
		applyGeneration(activeGen)

		httpSrv.Start()
		httpsSrv.Start()

		clients := make([]*restconfDSTClient, 4)
		for i := range clients {
			clients[i] = &restconfDSTClient{
				id:        i,
				slot:      i / 2,
				useTLS:    i%2 == 1,
				useBearer: i >= 2,
				useXML:    i == 1 || i == 2,
				rng:       rand.New(rand.NewPCG(seed, uint64(0x8527+i))),
			}
		}

		ensureConn := func(c *restconfDSTClient) (net.Conn, *bufio.Reader, bool) {
			if c.conn != nil {
				return c.conn, c.br, true
			}
			c.reconnects++
			if !c.useTLS {
				raw, err := vnet.DialContext(context.Background(), "tcp", httpSrv.Addr)
				if err != nil {
					return nil, nil, false
				}
				c.rawPipe, _ = raw.(*wiretest.PipeConn)
				c.conn = raw
				c.br = bufio.NewReader(raw)
				synctest.Wait()
				return c.conn, c.br, true
			}
			raw, err := vnet.DialContext(context.Background(), "tcp", httpsSrv.Addr)
			if err != nil {
				return nil, nil, false
			}
			c.rawPipe, _ = raw.(*wiretest.PipeConn)
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			tc := tls.Client(raw, &tls.Config{
				RootCAs:          pool,
				ServerName:       "localhost",
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
				Rand:             &pcgReader{rng: c.rng},
			})
			if err := tc.Handshake(); err != nil {
				c.resetConn()
				synctest.Wait()
				return nil, nil, false
			}
			_ = raw.SetDeadline(time.Time{})
			c.conn = tc
			c.br = bufio.NewReader(tc)
			synctest.Wait()
			return c.conn, c.br, true
		}

		doRequest := func(
			c *restconfDSTClient,
			gen int,
			method string,
			path string,
			contentType string,
			body []byte,
			extraHeaders ...[2]string,
		) (*http.Response, []byte, bool) {
			conn, br, ok := ensureConn(c)
			if !ok {
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|dial-fail", time.Since(epoch).Milliseconds(), c.id))
				return nil, nil, false
			}
			baseURL := httpSrv.URL
			if c.useTLS {
				baseURL = httpsSrv.URL
			}
			var bodyReader io.Reader
			if len(body) > 0 {
				bodyReader = bytes.NewReader(body)
			}
			req, err := http.NewRequest(method, baseURL+path, bodyReader)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = int64(len(body))
			req.Header.Set("Accept", c.acceptMediaType())
			if c.useBearer {
				req.Header.Set("Authorization", fmt.Sprintf("Bearer tok-g%d", gen))
			} else {
				req.SetBasicAuth("ops", fmt.Sprintf("pw-g%d", gen))
			}
			if contentType != "" {
				req.Header.Set("Content-Type", contentType)
			}
			for _, kv := range extraHeaders {
				req.Header.Set(kv[0], kv[1])
			}

			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if err := req.Write(conn); err != nil {
				c.resetConn()
				synctest.Wait()
				return nil, nil, false
			}
			resp, err := http.ReadResponse(br, req)
			if err != nil {
				c.resetConn()
				synctest.Wait()
				return nil, nil, false
			}
			respBody, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			_ = conn.SetDeadline(time.Time{})
			if err != nil {
				c.resetConn()
				synctest.Wait()
				return nil, nil, false
			}
			if resp.Close {
				c.resetConn()
			}
			synctest.Wait()
			return resp, respBody, true
		}

		runClientOp := func(c *restconfDSTClient, opKind int, slot int, gen int) bool {
			c.opSeq++
			switch opKind {
			case 0:
				slotPath := fmt.Sprintf("/restconf/data/example:slot=%d", slot)
				getResp, getBody, ok := doRequest(c, gen, http.MethodGet, slotPath, "", nil)
				if !ok {
					return false
				}
				if getResp.StatusCode != http.StatusOK {
					t.Fatalf("client %d GET %s status = %d, want 200 (body=%q)", c.id, slotPath, getResp.StatusCode, string(getBody))
				}
				etag := getResp.Header.Get("ETag")
				if etag == "" {
					t.Fatalf("client %d GET %s missing ETag", c.id, slotPath)
				}
				var cur restconfSlotDoc
				if err := json.Unmarshal(getBody, &cur); err != nil {
					t.Fatalf("client %d GET %s invalid JSON %q: %v", c.id, slotPath, string(getBody), err)
				}
				if cur.GenA != cur.GenB || cur.GenA < 1 || cur.GenA > gen {
					t.Fatalf("client %d observed torn slot %d: %+v (gen=%d)", c.id, slot, cur, gen)
				}

				nextSeq := cur.Seq + 1
				payload := []byte(fmt.Sprintf(`{"gen_a":%d,"gen_b":%d,"seq":%d}`, gen, gen, nextSeq))
				method := http.MethodPut
				if (c.opSeq+slot)%2 == 1 {
					method = http.MethodPatch
				}
				wrResp, wrBody, ok := doRequest(
					c,
					gen,
					method,
					slotPath,
					restconftest.MediaTypeJSON,
					payload,
					[2]string{"If-Match", etag},
				)
				if !ok {
					return false
				}
				if wrResp.StatusCode != http.StatusNoContent {
					t.Fatalf("client %d %s %s status = %d, want 204 (body=%q)", c.id, method, slotPath, wrResp.StatusCode, string(wrBody))
				}
				if newETag := wrResp.Header.Get("ETag"); newETag == "" || newETag == etag {
					t.Fatalf("client %d %s %s ETag = %q (prev %q), want rotated ETag", c.id, method, slotPath, newETag, etag)
				}
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|cas-%s|slot=%d|gen=%d|seq=%d",
					time.Since(epoch).Milliseconds(), c.id, method, slot, gen, nextSeq))
				return true

			case 1:
				c.ephemSeq++
				ephemID := fmt.Sprintf("c%d-%d", c.id, c.ephemSeq)
				ephemPath := "/restconf/ds/ietf-datastores:candidate/example:ephem=" + ephemID
				contentType := restconftest.MediaTypeJSON
				payload := []byte(fmt.Sprintf(`{"client":%d,"gen":%d}`, c.id, gen))
				if c.useXML {
					contentType = restconftest.MediaTypeXML
					payload = []byte(fmt.Sprintf(`<ephem xmlns="urn:example"><client>%d</client><gen>%d</gen></ephem>`, c.id, gen))
				}
				postResp, postBody, ok := doRequest(
					c,
					gen,
					http.MethodPost,
					ephemPath,
					contentType,
					payload,
					[2]string{"If-None-Match", "*"},
				)
				if !ok {
					return false
				}
				if postResp.StatusCode != http.StatusCreated {
					t.Fatalf("client %d POST %s status = %d, want 201 (body=%q)", c.id, ephemPath, postResp.StatusCode, string(postBody))
				}
				etag := postResp.Header.Get("ETag")
				if etag == "" || postResp.Header.Get("Location") != ephemPath {
					t.Fatalf("client %d POST %s headers ETag=%q Location=%q", c.id, ephemPath, etag, postResp.Header.Get("Location"))
				}

				delResp, delBody, ok := doRequest(
					c,
					gen,
					http.MethodDelete,
					ephemPath,
					"",
					nil,
					[2]string{"If-Match", etag},
				)
				if !ok {
					return false
				}
				if delResp.StatusCode != http.StatusNoContent {
					t.Fatalf("client %d DELETE %s status = %d, want 204 (body=%q)", c.id, ephemPath, delResp.StatusCode, string(delBody))
				}
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|ephem-ok|id=%s",
					time.Since(epoch).Milliseconds(), c.id, ephemID))
				return true

			case 2:
				const opPath = "/restconf/ds/ietf-datastores:operational/ietf-system:system-state"
				getResp, getBody, ok := doRequest(c, gen, http.MethodGet, opPath, "", nil)
				if !ok {
					return false
				}
				if getResp.StatusCode != http.StatusOK || string(getBody) != operationalSeed {
					t.Fatalf("client %d GET operational = (%d, %q), want (200, %q)", c.id, getResp.StatusCode, string(getBody), operationalSeed)
				}

				putResp, putBody, ok := doRequest(
					c,
					gen,
					http.MethodPut,
					opPath,
					restconftest.MediaTypeJSON,
					[]byte(`{"ro":false,"clock":"tampered"}`),
				)
				if !ok {
					return false
				}
				if putResp.StatusCode != http.StatusMethodNotAllowed {
					t.Fatalf("client %d PUT operational status = %d, want 405 (body=%q)", c.id, putResp.StatusCode, string(putBody))
				}
				if gotCT := putResp.Header.Get("Content-Type"); gotCT != c.acceptMediaType() {
					t.Fatalf("client %d PUT operational error Content-Type = %q, want %q", c.id, gotCT, c.acceptMediaType())
				}
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|nmda-ro-ok",
					time.Since(epoch).Milliseconds(), c.id))
				return true

			default:
				const rpcPath = "/restconf/operations/example:verify-gen"
				contentType := restconftest.MediaTypeJSON
				reqBody := []byte(fmt.Sprintf(`{"ietf-restconf:input":{"client":%d}}`, c.id))
				if c.useXML {
					contentType = restconftest.MediaTypeXML
					reqBody = []byte(fmt.Sprintf(`<input xmlns="urn:example"><client>%d</client></input>`, c.id))
				}
				rpcResp, rpcBody, ok := doRequest(c, gen, http.MethodPost, rpcPath, contentType, reqBody)
				if !ok {
					return false
				}
				if rpcResp.StatusCode != http.StatusOK {
					t.Fatalf("client %d POST %s status = %d, want 200 (body=%q)", c.id, rpcPath, rpcResp.StatusCode, string(rpcBody))
				}
				if gotCT := rpcResp.Header.Get("Content-Type"); gotCT != c.acceptMediaType() {
					t.Fatalf("client %d RPC Content-Type = %q, want %q", c.id, gotCT, c.acceptMediaType())
				}
				var genA, genB int
				if c.useXML {
					var parsed restconfVerifyOutputXML
					if err := xml.Unmarshal(rpcBody, &parsed); err != nil {
						t.Fatalf("client %d RPC invalid XML %q: %v", c.id, string(rpcBody), err)
					}
					genA, genB = parsed.GenA, parsed.GenB
				} else {
					var parsed restconfVerifyOutputJSON
					if err := json.Unmarshal(rpcBody, &parsed); err != nil {
						t.Fatalf("client %d RPC invalid JSON %q: %v", c.id, string(rpcBody), err)
					}
					genA, genB = parsed.Output.GenA, parsed.Output.GenB
				}
				if genA != genB || genA != gen {
					t.Fatalf("client %d RPC gen = (%d, %d), want %d", c.id, genA, genB, gen)
				}
				if genA > c.maxSeenGen {
					c.maxSeenGen = genA
				}
				res.trace = append(res.trace, fmt.Sprintf("t=%d|c=%d|rpc-gen=%d",
					time.Since(epoch).Milliseconds(), c.id, genA))
				return true
			}
		}

		for step := range steps {
			if step%4 == 2 {
				activeGen++
				applyGeneration(activeGen)
			}
			for _, c := range clients {
				op := c.rng.IntN(4)
				slot := c.rng.IntN(2)
				_ = runClientOp(c, op, slot, activeGen)
			}
			time.Sleep(10 * time.Millisecond)
			synctest.Wait()

			verifyRestconfServerInvariants(t, "httpSrv", httpSrv, activeGen)
			verifyRestconfServerInvariants(t, "httpsSrv", httpsSrv, activeGen)
		}

		for _, c := range clients {
			c.resetConn()
		}
		vnet.SetStreamConfig(wiretest.StreamConfig{
			MinDelay:       time.Millisecond,
			MaxDelay:       2 * time.Millisecond,
			MinSegment:     16,
			MaxSegment:     96,
			DisconnectRate: 0,
			Direction:      wiretest.DirInbound,
		})
		activeGen += 10
		applyGeneration(activeGen)
		time.Sleep(30 * time.Millisecond)
		synctest.Wait()

		for _, c := range clients {
			for op := range 4 {
				if !runClientOp(c, op, c.slot, activeGen) {
					t.Fatalf("healed RESTCONF client %d (tls=%v) failed op %d", c.id, c.useTLS, op)
				}
			}
			if c.maxSeenGen != activeGen {
				t.Fatalf("healed RESTCONF client %d maxSeenGen = %d, want %d", c.id, c.maxSeenGen, activeGen)
			}
			c.resetConn()
		}
		synctest.Wait()

		for _, entry := range []struct {
			name string
			srv  *restconftest.Server
		}{
			{"httpSrv", httpSrv},
			{"httpsSrv", httpsSrv},
		} {
			verifyRestconfServerInvariants(t, entry.name, entry.srv, activeGen)
			for slot := range 2 {
				key := fmt.Sprintf("example:slot=%d", slot)
				raw, ok := entry.srv.Resource(key)
				if !ok {
					t.Fatalf("healed %s missing %s", entry.name, key)
				}
				var doc restconfSlotDoc
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatalf("healed %s %s invalid JSON: %v", entry.name, key, err)
				}
				if doc.GenA != activeGen || doc.GenB != activeGen {
					t.Fatalf("healed %s %s converged to %+v, want gen %d", entry.name, key, doc, activeGen)
				}
			}
		}

		res.httpReqs = len(httpSrv.Requests())
		res.httpsReqs = len(httpsSrv.Requests())
		res.netStats = vnet.StreamStats()
		res.httpStats = httpLn.Stats()
		res.httpsStats = httpsLn.Stats()
		res.stateSummary = summarizeRestconfServer("http", httpSrv) + "\n" + summarizeRestconfServer("https", httpsSrv)

		closeStart := time.Now()
		httpSrv.Close()
		httpsSrv.Close()
		_ = vnet.Close()
		if d := time.Since(closeStart); d != 0 {
			t.Fatalf("RESTCONF Close waited %v virtual time, want 0", d)
		}
	})

	return res
}

func checkRestconfChaosSeed(t *testing.T, seed uint64, steps int) {
	t.Helper()
	r1 := runRestconfDST(t, seed, steps)
	r2 := runRestconfDST(t, seed, steps)
	if r1.httpReqs != r2.httpReqs ||
		r1.httpsReqs != r2.httpsReqs ||
		r1.netStats != r2.netStats ||
		r1.httpStats != r2.httpStats ||
		r1.httpsStats != r2.httpsStats ||
		r1.stateSummary != r2.stateSummary {
		t.Fatalf("seed %d RESTCONF simulation diverged:\nrun1=(http=%d https=%d netStats=%+v httpStats=%+v httpsStats=%+v)\nrun2=(http=%d https=%d netStats=%+v httpStats=%+v httpsStats=%+v)\nstate1=%s\nstate2=%s",
			seed,
			r1.httpReqs, r1.httpsReqs, r1.netStats, r1.httpStats, r1.httpsStats,
			r2.httpReqs, r2.httpsReqs, r2.netStats, r2.httpStats, r2.httpsStats,
			r1.stateSummary, r2.stateSummary)
	}
	if !slices.Equal(r1.trace, r2.trace) {
		t.Fatalf("seed %d RESTCONF trace diverged (len %d vs %d)", seed, len(r1.trace), len(r2.trace))
	}
}

type casCounterDoc struct {
	CountA  int    `json:"count_a"`
	CountB  int    `json:"count_b"`
	Applied [4]int `json:"applied"`
}

func TestDSTRestconfChaos(t *testing.T) {
	silenceStdLog(t)

	t.Run("SeedReplayAndChaosRapid", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			seed := rapid.Uint64().Draw(rt, "seed")
			steps := rapid.IntRange(10, 18).Draw(rt, "steps")
			checkRestconfChaosSeed(t, seed, steps)
		})
	})

	t.Run("ConcurrentClientGoroutinesOptimisticCAS", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ln := wiretest.NewStreamListener(20261220, wiretest.StreamConfig{
				MinDelay:          time.Millisecond,
				MaxDelay:          3 * time.Millisecond,
				MaxJitter:         time.Millisecond,
				MinSegment:        2,
				MaxSegment:        32,
				DisconnectRate:    0.30,
				MinDisconnectByte: 12,
				MaxDisconnectByte: 280,
				ResetRate:         0.50,
				Direction:         wiretest.DirInbound,
			})
			defer ln.Close()

			srv := restconftest.NewUnstartedServer(t)
			srv.Listener = ln
			srv.SetUser("ops", "cas-secret")
			srv.Start()
			defer srv.Close()

			const counterPath = "/restconf/data/example:cas-counter"
			targetURL := srv.URL + counterPath

			transports := make([]*http.Transport, 4)
			for i := range transports {
				transports[i] = &http.Transport{
					DialContext:     ln.DialContext,
					MaxConnsPerHost: 2,
				}
			}
			defer func() {
				for _, tr := range transports {
					tr.CloseIdleConnections()
				}
			}()

			var totalAttempts atomic.Int64
			var healed atomic.Bool
			maybeHeal := func() {
				if totalAttempts.Add(1) >= 16 && healed.CompareAndSwap(false, true) {
					ln.SetConfig(wiretest.StreamConfig{
						MinDelay:       time.Millisecond,
						MaxDelay:       2 * time.Millisecond,
						MinSegment:     16,
						MaxSegment:     96,
						DisconnectRate: 0,
						Direction:      wiretest.DirInbound,
					})
				}
			}

			var wg sync.WaitGroup
			for cid := range 4 {
				wg.Add(1)
				go func(cid int) {
					defer wg.Done()
					cli := &http.Client{
						Transport: transports[cid],
						Timeout:   600 * time.Millisecond,
					}
					for iter := 1; iter <= 4; iter++ {
						committed := false
						for range 48 {
							maybeHeal()

							getReq, err := http.NewRequest(http.MethodGet, targetURL, nil)
							if err != nil {
								t.Errorf("client %d NewRequest GET: %v", cid, err)
								return
							}
							getReq.SetBasicAuth("ops", "cas-secret")
							getReq.Header.Set("Accept", restconftest.MediaTypeJSON)

							getResp, err := cli.Do(getReq)
							if err != nil {
								continue
							}
							getBody, readErr := io.ReadAll(getResp.Body)
							_ = getResp.Body.Close()
							if readErr != nil {
								continue
							}

							if getResp.StatusCode == http.StatusNotFound {
								initDoc := casCounterDoc{CountA: 1, CountB: 1}
								initDoc.Applied[cid] = 1
								payload, _ := json.Marshal(initDoc)

								postReq, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(payload))
								if err != nil {
									t.Errorf("client %d NewRequest POST: %v", cid, err)
									return
								}
								postReq.SetBasicAuth("ops", "cas-secret")
								postReq.Header.Set("Accept", restconftest.MediaTypeJSON)
								postReq.Header.Set("Content-Type", restconftest.MediaTypeJSON)
								postReq.Header.Set("If-None-Match", "*")

								postResp, err := cli.Do(postReq)
								if err != nil {
									continue
								}
								_, _ = io.Copy(io.Discard, postResp.Body)
								_ = postResp.Body.Close()

								if postResp.StatusCode == http.StatusCreated {
									committed = true
									break
								}
								if postResp.StatusCode == http.StatusPreconditionFailed || postResp.StatusCode == http.StatusConflict {
									continue
								}
								t.Errorf("client %d unexpected POST status %d", cid, postResp.StatusCode)
								return
							}

							if getResp.StatusCode != http.StatusOK {
								t.Errorf("client %d unexpected GET status %d", cid, getResp.StatusCode)
								return
							}
							etag := getResp.Header.Get("ETag")
							if etag == "" {
								t.Errorf("client %d GET missing ETag", cid)
								return
							}
							var cur casCounterDoc
							if err := json.Unmarshal(getBody, &cur); err != nil {
								t.Errorf("client %d GET invalid JSON %q: %v", cid, string(getBody), err)
								return
							}
							sumApplied := cur.Applied[0] + cur.Applied[1] + cur.Applied[2] + cur.Applied[3]
							if cur.CountA != cur.CountB || cur.CountA != sumApplied {
								t.Errorf("client %d observed torn CAS counter: %+v", cid, cur)
								return
							}
							if cur.Applied[cid] == iter {
								committed = true
								break
							}
							if cur.Applied[cid] != iter-1 {
								t.Errorf("client %d unexpected applied count %d on iter %d", cid, cur.Applied[cid], iter)
								return
							}

							next := cur
							next.CountA++
							next.CountB++
							next.Applied[cid] = iter
							payload, _ := json.Marshal(next)

							putReq, err := http.NewRequest(http.MethodPut, targetURL, bytes.NewReader(payload))
							if err != nil {
								t.Errorf("client %d NewRequest PUT: %v", cid, err)
								return
							}
							putReq.SetBasicAuth("ops", "cas-secret")
							putReq.Header.Set("Accept", restconftest.MediaTypeJSON)
							putReq.Header.Set("Content-Type", restconftest.MediaTypeJSON)
							putReq.Header.Set("If-Match", etag)

							putResp, err := cli.Do(putReq)
							if err != nil {
								continue
							}
							_, _ = io.Copy(io.Discard, putResp.Body)
							_ = putResp.Body.Close()

							if putResp.StatusCode == http.StatusNoContent {
								committed = true
								break
							}
							if putResp.StatusCode == http.StatusPreconditionFailed {
								continue
							}
							t.Errorf("client %d unexpected PUT status %d", cid, putResp.StatusCode)
							return
						}
						if !committed {
							t.Errorf("client %d iter %d failed to commit CAS increment", cid, iter)
							return
						}
					}
				}(cid)
			}
			wg.Wait()

			for _, tr := range transports {
				tr.CloseIdleConnections()
			}
			synctest.Wait()

			raw, ok := srv.Resource("example:cas-counter")
			if !ok {
				t.Fatal("missing example:cas-counter after concurrent CAS")
			}
			var finalDoc casCounterDoc
			if err := json.Unmarshal(raw, &finalDoc); err != nil {
				t.Fatalf("invalid final example:cas-counter JSON %q: %v", string(raw), err)
			}
			if finalDoc.CountA != 16 || finalDoc.CountB != 16 || finalDoc.Applied != [4]int{4, 4, 4, 4} {
				t.Fatalf("final CAS counter = %+v, want count_a=16 count_b=16 applied=[4 4 4 4]", finalDoc)
			}
		})
	})
}

func FuzzDSTRestconfChaos(f *testing.F) {
	f.Add(uint64(1), uint8(12))
	f.Add(uint64(20261220), uint8(15))
	f.Add(uint64(0x80408527), uint8(16))
	f.Fuzz(func(t *testing.T, seed uint64, rawSteps uint8) {
		silenceStdLog(t)
		steps := 10 + int(rawSteps%10)
		checkRestconfChaosSeed(t, seed, steps)
	})
}
