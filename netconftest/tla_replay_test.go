//go:build tlareplay

package netconftest

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// TestTLAReplay executes the bounded sequential projection of the session
// model. Generate expectations from the checked-out model, never a fixture
// derived from the Go implementation.
func TestTLAReplay(t *testing.T) {
	const checker = "../.agents/skills/netconftest-session-protocol/scripts/check.go"
	cmd := exec.CommandContext(t.Context(), "go", "run", checker, "--strict-drift", "--replay", "--workers=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generate TLC expectations: %v\n%s", err, out)
	}

	// A killed session can no longer initiate requests. Pin each depth so
	// a truncated export or a missing transition cannot silently pass.
	wantCounts := [4]int{0, 20, 380, 7040}
	var counts [4]int
	expected := make(map[string]string)
	var traces []string
	for line := range strings.Lines(string(out)) {
		row, ok := strings.CutPrefix(strings.TrimSpace(line), "REPLAY ")
		if !ok {
			continue
		}
		trace, state, ok := strings.Cut(row, " ")
		depth := 1 + strings.Count(trace, ",")
		if !ok || state == "" || depth >= len(counts) || expected[trace] != "" {
			t.Fatalf("invalid or duplicate TLC row %q", row)
		}
		counts[depth]++
		expected[trace] = state
		traces = append(traces, trace)
	}
	if counts != wantCounts {
		t.Fatalf("TLC trace counts by depth = %v, want %v", counts, wantCounts)
	}
	for _, trace := range traces {
		replayTrace(t, trace, expected)
	}
	t.Logf("matched %d TLC traces with up to three RPCs across two sessions", len(traces))
}

// Each session copies a distinct XML value. Built-in edit-config only
// validates its target and locks, so it cannot represent a datastore write.
const replayCfg2 = `<c xmlns="urn:cfg" v="2"/>`

var replayRequests = map[string][]byte{
	"lock_run":         rpcLockRunning,
	"lock_cand":        rpcLockCandidate,
	"unlock_run":       rpcUnlockRunning,
	"unlock_cand":      rpcUnlockCandidate,
	"copy_inline_cand": rpcCopyInlineCand1,
	"commit":           rpcCommit,
	"discard":          rpcDiscardChanges,
	"commit_confirmed": []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><commit><confirmed/></commit></rpc>`),
	"cancel_commit":    []byte(`<rpc xmlns="` + baseNS + `" message-id="op"><cancel-commit/></rpc>`),
	"kill_other":       rpcKill2,
}

func replayTrace(t *testing.T, trace string, expected map[string]string) {
	t.Helper()
	srv := newEmptyFormalServer(DefaultCapabilities())
	defer func() {
		srv.cancel()
		srv.wg.Wait()
	}()
	var sessions [2]*session
	for slot := range sessions {
		if err := openFormalSession(srv, &sessions, slot); err != nil {
			t.Fatal(err)
		}
	}

	steps := strings.Split(trace, ",")
	for i, step := range steps {
		prefix := strings.Join(steps[:i+1], ",")
		id, op, ok := strings.Cut(step, ":")
		raw := replayRequests[op]
		if !ok || (id != "s1" && id != "s2") || raw == nil {
			t.Fatalf("unknown TLC request %q in %s", step, trace)
		}
		se := sessions[0]
		if id == "s2" {
			se = sessions[1]
			switch op {
			case "kill_other":
				raw = rpcKill1
			case "copy_inline_cand":
				raw = bytes.Replace(raw, []byte(formalCfg1), []byte(replayCfg2), 1)
			}
		}

		ch := se.ch.(*memSSHChannel)
		ch.resetStepFrames()
		se.handleMessage(raw)
		frames, _, _, _, _, err := ch.snapshotFrames()
		if err != nil || len(frames) != 1 || frames[0].kind != "rpc-reply" || frames[0].hasOK == (frames[0].errorTag != "") {
			t.Fatalf("%s: expected one ok or error reply, got %+v, err=%v", prefix, frames, err)
		}
		reply := "ok"
		if frames[0].errorTag != "" {
			reply = "err"
		}
		records := srv.RPCs()
		if len(records) != i+1 || records[i].SessionID != se.id || !bytes.Equal(records[i].Message, raw) {
			t.Fatalf("%s: unexpected RPC log %+v", prefix, records)
		}
		if got, want := replayState(srv)+" reply="+reply, expected[prefix]; got != want {
			t.Fatalf("after %s\n Go: %s\nTLC: %s", prefix, got, want)
		}
	}
}

// Match the names in NetconfReplay.EmitReplay. The initial XML and the two
// inline copies correspond to the three abstract values init, s1 and s2.
func replayState(srv *Server) string {
	value := func(xml string) string {
		switch xml {
		case formalCfg0:
			return "init"
		case formalCfg1:
			return "s1"
		case replayCfg2:
			return "s2"
		default:
			return fmt.Sprintf("unexpected(%q)", xml)
		}
	}
	id := func(n uint32) string {
		if n == 0 {
			return "none"
		}
		return fmt.Sprintf("s%d", n)
	}
	boolean := func(v bool) string {
		if v {
			return "TRUE"
		}
		return "FALSE"
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	mode, owner, rollback := "none", "none", "init"
	if cc := srv.confirmed; cc != nil {
		mode, owner, rollback = "ephemeral", id(cc.sessionID), value(cc.rollbackRunning)
		if cc.hasPersist {
			mode = "persist"
		}
	}
	return fmt.Sprintf("running=%s candidate=%s dirty=%s lockRun=%s lockCand=%s confirmed=%s owner=%s rollback=%s live1=%s live2=%s",
		value(srv.running), value(srv.configLocked(Candidate)), boolean(srv.candidate != nil),
		id(srv.locks[Running]), id(srv.locks[Candidate]), mode, owner, rollback,
		boolean(srv.live[1] != nil), boolean(srv.live[2] != nil))
}
