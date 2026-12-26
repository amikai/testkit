package smtptest

import (
	"bytes"
	"cmp"
	"slices"
	"strings"
	"testing"

	"github.com/amikai/testkit/internal/lock"
)

const (
	maxTranscripts     = 32
	maxTranscriptBytes = 64 << 10
	truncatedMarker    = "[transcript truncated]"
)

// transcriptStore records per-connection transcripts. A nil store is
// disabled: every method is a no-op.
type transcriptStore struct {
	mu    lock.Mutex
	slots []transcript
}

type transcript struct {
	id        int
	remote    string
	buf       []byte
	truncated bool
}

func (ts *transcriptStore) admit(id int, remote string) {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.slots) == maxTranscripts {
		oldest := slices.MinFunc(ts.slots, func(a, b transcript) int { return cmp.Compare(a.id, b.id) })
		ts.slots = slices.DeleteFunc(ts.slots, func(t transcript) bool { return t.id == oldest.id })
	}
	ts.slots = append(ts.slots, transcript{id: id, remote: remote})
}

func (ts *transcriptStore) add(id int, entry string) {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	i := slices.IndexFunc(ts.slots, func(t transcript) bool { return t.id == id })
	if i < 0 || ts.slots[i].truncated {
		return
	}
	t := &ts.slots[i]
	if t.buf == nil {
		t.buf = make([]byte, 0, maxTranscriptBytes)
	}
	// Room for the marker stays reserved, so the buffer never grows.
	if len(t.buf)+len(entry)+1 > maxTranscriptBytes-len(truncatedMarker)-1 {
		entry, t.truncated = truncatedMarker, true
	}
	t.buf = append(t.buf, entry...)
	t.buf = append(t.buf, '\n')
}

func (ts *transcriptStore) logTo(tb testing.TB) {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	slots := slices.Clone(ts.slots)
	ts.mu.Unlock()
	slices.SortFunc(slots, func(a, b transcript) int { return cmp.Compare(a.id, b.id) })
	for _, t := range slots {
		tb.Logf("smtptest: transcript of connection %d from %s:\n%s", t.id, t.remote, bytes.TrimSuffix(t.buf, []byte("\n")))
	}
}

func authEntry(arg string) string {
	fields := authFields(arg)
	if len(fields) == 0 {
		return "AUTH"
	}
	mech := strings.ToUpper(fields[0])
	switch {
	case !slices.Contains(offeredMechanisms(false), mech):
		return "AUTH <redacted>"
	case len(fields) == 1:
		return "AUTH " + mech
	}
	return "AUTH " + mech + " <redacted>"
}

// maskAuthValues masks the value after every case-insensitive "AUTH=" in a
// MAIL line, through the next space or tab. It ignores path syntax, because a
// malformed path has no trustworthy boundary; masking text that only looks
// like a parameter is harmless.
func maskAuthValues(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if !hasPrefixFold(s[i:], "AUTH=") {
			b.WriteByte(s[i])
			i++
			continue
		}
		b.WriteString("AUTH=<redacted>")
		i += len("AUTH=")
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
	}
	return b.String()
}

func escapeNonPrintable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= ' ' && c < 0x7f {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789abcdef"
		b.WriteString(`\x`)
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0xf])
	}
	return b.String()
}
