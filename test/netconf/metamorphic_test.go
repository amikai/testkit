package netconf_test

import (
	"bufio"
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"pgregory.net/rapid"

	"github.com/amikai/testkit/netconftest"
	"github.com/amikai/testkit/wiretest"
)

const (
	metaNCAppNS   = "urn:example:app"
	metaNCInitCfg = `<app xmlns="` + metaNCAppNS + `"><k>init</k></app>`
)

type metaNCTB interface {
	Helper()
	Fatalf(string, ...any)
}

type metaNCKind uint8

const (
	metaOpLock metaNCKind = iota
	metaOpUnlock
	metaOpEditConfig
	metaOpCopyConfigInline
	metaOpCopyConfigDS
	metaOpGetConfig
	metaOpCommit
	metaOpDiscardChanges
	metaOpValidate
	metaOpCloseSession
)

type metaNCRPC struct {
	id         string
	kind       metaNCKind
	target     string
	source     string
	inlineXML  string
	errVariant int
}

type metaNCRunResult struct {
	running   string
	candidate string
	startup   string
	rpcs      []netconftest.RPC
	replies   []string
}

type metaNCRig struct {
	srv        *netconftest.Server
	cli        *ssh.Client
	needsReset bool
}

func newMetaNCRig(t *testing.T) *metaNCRig {
	t.Helper()
	ln := wiretest.NewPipeListener()
	ln.SetReadBufferSize(-1)

	srv := netconftest.NewUnstartedServer()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	srv.SetConfig(netconftest.Running, metaNCInitCfg)
	srv.SetConfig(netconftest.Startup, metaNCInitCfg)

	rawConn, err := ln.DialContext(context.Background(), "tcp", srv.Addr)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr, srv.ClientConfig("admin", "admin"))
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	cli := ssh.NewClient(sc, chans, reqs)
	t.Cleanup(func() { _ = cli.Close() })
	return &metaNCRig{srv: srv, cli: cli}
}

func TestMetamorphicNETCONFChunkSegmentationAndNamespaceEquivalence(t *testing.T) {
	rigSingle := newMetaNCRig(t)
	rigSegmented := newMetaNCRig(t)
	rigNC := newMetaNCRig(t)
	rigCustom := newMetaNCRig(t)

	rapid.Check(t, func(rt *rapid.T) {
		ops, endsWithClose := metaDrawNCRPCSequence(rt)

		docsDefault := metaRenderNCSequence(ops, "", false)
		docsNC := metaRenderNCSequence(ops, "nc", false)
		docsCustomWS := metaRenderNCSequence(ops, "netconf0", true)

		singleChunkFrames := make([][]byte, len(docsDefault))
		for i, doc := range docsDefault {
			singleChunkFrames[i] = []byte(fmt.Sprintf("\n#%d\n%s\n##\n", len(doc), doc))
		}

		var multiChunkStream []byte
		for _, doc := range docsDefault {
			multiChunkStream = append(multiChunkStream, metaBuildMultiChunkFrame(rt, doc)...)
		}
		segmentedWrites := metaSplitSSHStreamSegments(rt, multiChunkStream)

		framesNC := make([][]byte, len(docsNC))
		for i, doc := range docsNC {
			framesNC[i] = []byte(fmt.Sprintf("\n#%d\n%s\n##\n", len(doc), doc))
		}
		framesCustom := make([][]byte, len(docsCustomWS))
		for i, doc := range docsCustomWS {
			framesCustom[i] = metaBuildMultiChunkFrame(rt, doc)
		}

		var (
			runSingle, runSegmented, runNC, runCustom metaNCRunResult
			errSingle, errSegmented, errNC, errCustom error
			wg                                        sync.WaitGroup
		)
		wg.Add(4)
		go func() {
			defer wg.Done()
			runSingle, errSingle = rigSingle.execute(singleChunkFrames, len(ops), endsWithClose)
		}()
		go func() {
			defer wg.Done()
			runSegmented, errSegmented = rigSegmented.execute(segmentedWrites, len(ops), endsWithClose)
		}()
		go func() {
			defer wg.Done()
			runNC, errNC = rigNC.execute(framesNC, len(ops), endsWithClose)
		}()
		go func() {
			defer wg.Done()
			runCustom, errCustom = rigCustom.execute(framesCustom, len(ops), endsWithClose)
		}()
		wg.Wait()

		for _, err := range []error{errSingle, errSegmented, errNC, errCustom} {
			if err != nil {
				rt.Fatalf("NETCONF execution failed: %v", err)
			}
		}

		if runSingle.running != runSegmented.running {
			rt.Fatalf("Relation A running config mismatch:\nsingle:    %q\nsegmented: %q", runSingle.running, runSegmented.running)
		}
		if runSingle.candidate != runSegmented.candidate {
			rt.Fatalf("Relation A candidate config mismatch:\nsingle:    %q\nsegmented: %q", runSingle.candidate, runSegmented.candidate)
		}
		if runSingle.startup != runSegmented.startup {
			rt.Fatalf("Relation A startup config mismatch:\nsingle:    %q\nsegmented: %q", runSingle.startup, runSegmented.startup)
		}
		metaAssertSameRecordedRPCs(rt, "Relation A", runSingle.rpcs, runSegmented.rpcs)
		if !slices.Equal(runSingle.replies, runSegmented.replies) {
			rt.Fatalf("Relation A deframed reply mismatch:\nsingle:    %q\nsegmented: %q", runSingle.replies, runSegmented.replies)
		}

		metaAssertSameRecordedRPCs(rt, "Relation B (default vs nc)", runSingle.rpcs, runNC.rpcs)
		metaAssertSameRecordedRPCs(rt, "Relation B (default vs netconf0)", runSingle.rpcs, runCustom.rpcs)

		metaAssertEquivalentDatastore(rt, "running (default vs nc)", runSingle.running, runNC.running)
		metaAssertEquivalentDatastore(rt, "running (default vs netconf0)", runSingle.running, runCustom.running)
		metaAssertEquivalentDatastore(rt, "candidate (default vs nc)", runSingle.candidate, runNC.candidate)
		metaAssertEquivalentDatastore(rt, "candidate (default vs netconf0)", runSingle.candidate, runCustom.candidate)
		metaAssertEquivalentDatastore(rt, "startup (default vs nc)", runSingle.startup, runNC.startup)
		metaAssertEquivalentDatastore(rt, "startup (default vs netconf0)", runSingle.startup, runCustom.startup)

		metaAssertEquivalentReplies(rt, "default vs nc", runSingle.replies, runNC.replies)
		metaAssertEquivalentReplies(rt, "default vs netconf0", runSingle.replies, runCustom.replies)
	})
}

func (rig *metaNCRig) openChunkedSession() (*rapidSession, error) {
	ch, chReqs, err := rig.cli.OpenChannel("session", nil)
	if err != nil {
		return nil, fmt.Errorf("OpenChannel: %w", err)
	}
	go ssh.DiscardRequests(chReqs)
	if ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"netconf"})); err != nil || !ok {
		_ = ch.Close()
		return nil, fmt.Errorf("SendRequest subsystem: ok=%v err=%w", ok, err)
	}
	sess := &rapidSession{
		ch:      ch,
		r:       bufio.NewReader(ch),
		chunked: false,
		alive:   true,
	}
	if _, err := sess.recvFrame(); err != nil {
		_ = ch.Close()
		return nil, fmt.Errorf("read server hello: %w", err)
	}
	hello := `<hello xmlns="` + ncBaseNS + `"><capabilities><capability>` + netconftest.CapBase11 + `</capability></capabilities></hello>`
	if err := sess.sendFrame(hello); err != nil {
		_ = ch.Close()
		return nil, fmt.Errorf("send client hello: %w", err)
	}
	sess.chunked = true
	return sess, nil
}

func (rig *metaNCRig) discardAndClose(sess *rapidSession) error {
	for _, rpc := range []string{
		`<rpc xmlns="` + ncBaseNS + `" message-id="rst-1"><discard-changes/></rpc>`,
		`<rpc xmlns="` + ncBaseNS + `" message-id="rst-2"><close-session/></rpc>`,
	} {
		if err := sess.sendFrame(rpc); err != nil {
			return err
		}
		if _, err := sess.recvFrame(); err != nil {
			return err
		}
	}
	return nil
}

func (rig *metaNCRig) prepareCleanState() error {
	if rig.needsReset {
		sess, err := rig.openChunkedSession()
		if err != nil {
			return err
		}
		err = rig.discardAndClose(sess)
		_ = sess.ch.Close()
		if err != nil {
			return err
		}
		rig.needsReset = false
	}
	rig.srv.SetConfig(netconftest.Running, metaNCInitCfg)
	rig.srv.SetConfig(netconftest.Startup, metaNCInitCfg)
	return nil
}

func (rig *metaNCRig) execute(writes [][]byte, wantReplies int, endsWithClose bool) (metaNCRunResult, error) {
	if err := rig.prepareCleanState(); err != nil {
		return metaNCRunResult{}, fmt.Errorf("prepareCleanState: %w", err)
	}
	rig.needsReset = true
	rpcBase := len(rig.srv.RPCs())

	sess, err := rig.openChunkedSession()
	if err != nil {
		return metaNCRunResult{}, err
	}
	defer sess.ch.Close()

	type recvOut struct {
		replies []string
		err     error
	}
	done := make(chan recvOut, 1)
	go func() {
		replies := make([]string, 0, wantReplies)
		for range wantReplies {
			rep, rerr := sess.recvFrame()
			if rerr != nil {
				done <- recvOut{replies: replies, err: rerr}
				return
			}
			replies = append(replies, rep)
		}
		done <- recvOut{replies: replies}
	}()

	for _, w := range writes {
		if len(w) == 0 {
			continue
		}
		if _, werr := sess.ch.Write(w); werr != nil {
			return metaNCRunResult{}, fmt.Errorf("ssh channel Write: %w", werr)
		}
	}

	out := <-done
	if out.err != nil {
		return metaNCRunResult{}, fmt.Errorf("recvFrame (%d/%d): %w", len(out.replies), wantReplies, out.err)
	}

	res := metaNCRunResult{
		running:   rig.srv.Config(netconftest.Running),
		candidate: rig.srv.Config(netconftest.Candidate),
		startup:   rig.srv.Config(netconftest.Startup),
		rpcs:      rig.srv.RPCs()[rpcBase:],
		replies:   out.replies,
	}

	if !endsWithClose {
		if err := rig.discardAndClose(sess); err != nil {
			return metaNCRunResult{}, fmt.Errorf("cleanup discardAndClose: %w", err)
		}
		rig.needsReset = false
	}
	return res, nil
}

func metaBuildMultiChunkFrame(rt *rapid.T, doc string) []byte {
	var buf []byte
	off := 0
	if len(doc) >= 4 {
		buf = append(buf, "\n#1\n"...)
		buf = append(buf, doc[0])
		buf = append(buf, "\n#3\n"...)
		buf = append(buf, doc[1:4]...)
		off = 4
	}
	for off < len(doc) {
		n := min(rapid.IntRange(1, 13).Draw(rt, "rfc6242ChunkSize"), len(doc)-off)
		buf = append(buf, "\n#"...)
		buf = strconv.AppendInt(buf, int64(n), 10)
		buf = append(buf, '\n')
		buf = append(buf, doc[off:off+n]...)
		off += n
	}
	return append(buf, "\n##\n"...)
}

func metaSplitSSHStreamSegments(rt *rapid.T, stream []byte) [][]byte {
	var segs [][]byte
	for off := 0; off < len(stream); {
		b := stream[off]
		if (b == '\n' || b == '#') && rapid.Bool().Draw(rt, "splitMarker1B") {
			segs = append(segs, stream[off:off+1])
			off++
			continue
		}
		n := min(rapid.IntRange(1, 15).Draw(rt, "sshWriteSeg"), len(stream)-off)
		segs = append(segs, stream[off:off+n])
		off += n
	}
	return segs
}

func metaDrawNCRPCSequence(rt *rapid.T) ([]metaNCRPC, bool) {
	datastores := []string{"running", "candidate", "startup"}
	count := rapid.IntRange(4, 12).Draw(rt, "rpcCount")
	ops := make([]metaNCRPC, 0, count+1)

	for i := range count {
		id := fmt.Sprintf("m-%d", i+1)
		kind := metaNCKind(rapid.IntRange(0, 8).Draw(rt, fmt.Sprintf("kind_%d", i)))
		op := metaNCRPC{
			id:         id,
			kind:       kind,
			target:     rapid.SampledFrom(datastores).Draw(rt, "target"),
			source:     rapid.SampledFrom(datastores).Draw(rt, "source"),
			errVariant: rapid.IntRange(0, 4).Draw(rt, "errVariant"),
		}
		if kind == metaOpCopyConfigInline || kind == metaOpEditConfig || kind == metaOpValidate {
			val := rapid.SampledFrom([]string{"v1", "alpha", "42", "edge-a"}).Draw(rt, "appVal")
			tag := rapid.SampledFrom([]string{"k", "mode", "item"}).Draw(rt, "appTag")
			if rapid.Bool().Draw(rt, "nestedApp") {
				op.inlineXML = fmt.Sprintf(`<app xmlns="%s"><%s>%s</%s><sub flag="on">ok</sub></app>`, metaNCAppNS, tag, val, tag)
			} else {
				op.inlineXML = fmt.Sprintf(`<app xmlns="%s"><%s>%s</%s></app>`, metaNCAppNS, tag, val, tag)
			}
		}
		ops = append(ops, op)
	}

	withClose := rapid.IntRange(0, 3).Draw(rt, "withClose") != 0
	if withClose {
		ops = append(ops, metaNCRPC{
			id:   fmt.Sprintf("m-%d", len(ops)+1),
			kind: metaOpCloseSession,
		})
	}
	return ops, withClose
}

func metaRenderNCSequence(ops []metaNCRPC, prefix string, extraWS bool) []string {
	out := make([]string, len(ops))
	for i, op := range ops {
		out[i] = metaRenderNCRPC(op, prefix, extraWS)
	}
	return out
}

func metaRenderNCRPC(op metaNCRPC, prefix string, extraWS bool) string {
	q := func(local string) string {
		if prefix == "" {
			return local
		}
		return prefix + ":" + local
	}
	sep := ""
	innerSep := ""
	lead := ""
	if extraWS {
		lead = "\n  "
		sep = "\n    "
		innerSep = "\n      "
	}

	nsDecl := `xmlns="` + ncBaseNS + `"`
	if prefix != "" {
		nsDecl = `xmlns:` + prefix + `="` + ncBaseNS + `"`
	}

	openElem := func(local string) string { return "<" + q(local) + ">" }
	closeElem := func(local string) string { return "</" + q(local) + ">" }
	emptyElem := func(local string) string {
		if extraWS {
			return "<" + q(local) + " />"
		}
		return "<" + q(local) + "/>"
	}

	var body string
	switch op.kind {
	case metaOpLock:
		if op.errVariant == 0 {
			body = openElem("lock") + sep + emptyElem("target") + sep + closeElem("lock")
		} else {
			body = openElem("lock") + innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") + sep + closeElem("lock")
		}

	case metaOpUnlock:
		if op.errVariant == 0 {
			body = emptyElem("unlock")
		} else {
			body = openElem("unlock") + innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") + sep + closeElem("unlock")
		}

	case metaOpEditConfig:
		switch op.errVariant {
		case 0:
			body = openElem("edit-config") + innerSep + openElem("target") + innerSep + emptyElem("candidate") + innerSep + closeElem("target") + sep + closeElem("edit-config")
		case 1:
			body = openElem("edit-config") + innerSep + openElem("target") + innerSep + emptyElem("candidate") + innerSep + closeElem("target") + innerSep + openElem("url") + "https://example.test/cfg.xml" + closeElem("url") + sep + closeElem("edit-config")
		default:
			body = openElem("edit-config") + innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") + innerSep + openElem("config") + op.inlineXML + closeElem("config") + sep + closeElem("edit-config")
		}

	case metaOpCopyConfigInline:
		body = openElem("copy-config") +
			innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") +
			innerSep + openElem("source") + innerSep + openElem("config") + op.inlineXML + closeElem("config") + innerSep + closeElem("source") +
			sep + closeElem("copy-config")

	case metaOpCopyConfigDS:
		if op.errVariant == 0 {
			body = openElem("copy-config") +
				innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") +
				innerSep + openElem("source") + innerSep + openElem("url") + "https://example.test/src.xml" + closeElem("url") + innerSep + closeElem("source") +
				sep + closeElem("copy-config")
		} else {
			body = openElem("copy-config") +
				innerSep + openElem("target") + innerSep + emptyElem(op.target) + innerSep + closeElem("target") +
				innerSep + openElem("source") + innerSep + emptyElem(op.source) + innerSep + closeElem("source") +
				sep + closeElem("copy-config")
		}

	case metaOpGetConfig:
		if op.errVariant == 0 {
			body = openElem("get-config") + innerSep + emptyElem("source") + sep + closeElem("get-config")
		} else {
			body = openElem("get-config") + innerSep + openElem("source") + innerSep + emptyElem(op.source) + innerSep + closeElem("source") + sep + closeElem("get-config")
		}

	case metaOpCommit:
		body = emptyElem("commit")

	case metaOpDiscardChanges:
		body = emptyElem("discard-changes")

	case metaOpValidate:
		switch op.errVariant {
		case 0:
			body = openElem("validate") + innerSep + openElem("source") + innerSep + openElem("url") + "https://example.test/val.xml" + closeElem("url") + innerSep + closeElem("source") + sep + closeElem("validate")
		case 1:
			body = openElem("validate") + innerSep + openElem("source") + innerSep + openElem("config") + op.inlineXML + closeElem("config") + innerSep + closeElem("source") + sep + closeElem("validate")
		default:
			body = openElem("validate") + innerSep + openElem("source") + innerSep + emptyElem(op.source) + innerSep + closeElem("source") + sep + closeElem("validate")
		}

	case metaOpCloseSession:
		body = emptyElem("close-session")
	}

	if extraWS {
		return fmt.Sprintf("%s<%s\n    %s\n    message-id=%q>%s%s\n  </%s>\n",
			lead, q("rpc"), nsDecl, op.id, sep, body, q("rpc"))
	}
	return fmt.Sprintf(`<%s %s message-id=%q>%s</%s>`, q("rpc"), nsDecl, op.id, body, q("rpc"))
}

func metaAssertSameRecordedRPCs(tb metaNCTB, label string, a, b []netconftest.RPC) {
	tb.Helper()
	if len(a) != len(b) {
		tb.Fatalf("%s: RPC count mismatch: %d vs %d", label, len(a), len(b))
	}
	for i := range a {
		if a[i].Operation != b[i].Operation || a[i].Namespace != b[i].Namespace || a[i].MessageID != b[i].MessageID {
			tb.Fatalf("%s: RPC[%d] mismatch: (%s, %s, %s) vs (%s, %s, %s)",
				label, i,
				a[i].Operation, a[i].Namespace, a[i].MessageID,
				b[i].Operation, b[i].Namespace, b[i].MessageID)
		}
	}
}

func metaAssertEquivalentDatastore(tb metaNCTB, label, cfgA, cfgB string) {
	tb.Helper()
	nodesA, errA := parseResolvedFragment(cfgA)
	if errA != nil {
		tb.Fatalf("%s: parse cfgA %q: %v", label, cfgA, errA)
	}
	nodesB, errB := parseResolvedFragment(cfgB)
	if errB != nil {
		tb.Fatalf("%s: parse cfgB %q: %v", label, cfgB, errB)
	}
	if !equalResolvedNodes(nodesA, nodesB) {
		tb.Fatalf("%s: resolved datastore XML diverged:\ncfgA: %s\ncfgB: %s", label, cfgA, cfgB)
	}
	metaAssertAppNamespaceClean(tb, label, nodesB)
}

func metaAssertAppNamespaceClean(tb metaNCTB, label string, nodes []resolvedNode) {
	tb.Helper()
	for _, n := range nodes {
		if n.name.Space != metaNCAppNS {
			tb.Fatalf("%s: payload element %q leaked into namespace %q (want %q)", label, n.name.Local, n.name.Space, metaNCAppNS)
		}
		for _, attr := range n.attrs {
			if attr.name.Space == ncBaseNS {
				tb.Fatalf("%s: payload attribute %v leaked base NETCONF namespace", label, attr.name)
			}
		}
		metaAssertAppNamespaceClean(tb, label, n.children)
	}
}

func metaAssertEquivalentReplies(tb metaNCTB, label string, repsA, repsB []string) {
	tb.Helper()
	if len(repsA) != len(repsB) {
		tb.Fatalf("%s: reply count mismatch: %d vs %d", label, len(repsA), len(repsB))
	}
	for i := range repsA {
		docA, errA := parseNCReply(repsA[i])
		if errA != nil {
			tb.Fatalf("%s: parse replyA[%d]: %v", label, i, errA)
		}
		docB, errB := parseNCReply(repsB[i])
		if errB != nil {
			tb.Fatalf("%s: parse replyB[%d]: %v", label, i, errB)
		}
		if docA.attr("message-id") != docB.attr("message-id") {
			tb.Fatalf("%s: reply[%d] message-id mismatch: %q vs %q", label, i, docA.attr("message-id"), docB.attr("message-id"))
		}
		if docA.isOK() != docB.isOK() || docA.isErr() != docB.isErr() {
			tb.Fatalf("%s: reply[%d] outcome mismatch:\nA: %s\nB: %s", label, i, repsA[i], repsB[i])
		}
		if !slices.Equal(docA.Errors, docB.Errors) {
			tb.Fatalf("%s: reply[%d] error tags mismatch: %+v vs %+v", label, i, docA.Errors, docB.Errors)
		}
		if (docA.Data != nil) != (docB.Data != nil) {
			tb.Fatalf("%s: reply[%d] data presence mismatch:\nA: %s\nB: %s", label, i, repsA[i], repsB[i])
		}
		if docA.Data != nil {
			dataA, err := extractElementResolved(repsA[i], "data")
			if err != nil {
				tb.Fatalf("%s: extract dataA[%d]: %v", label, i, err)
			}
			dataB, err := extractElementResolved(repsB[i], "data")
			if err != nil {
				tb.Fatalf("%s: extract dataB[%d]: %v", label, i, err)
			}
			if !equalResolvedNodes(dataA, dataB) {
				tb.Fatalf("%s: reply[%d] <data> XML mismatch:\nA: %s\nB: %s", label, i, repsA[i], repsB[i])
			}
		}
	}
}
