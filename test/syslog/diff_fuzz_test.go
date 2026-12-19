package syslog_test

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/crewjam/rfc5424"

	"github.com/amikai/testkit/syslogtest"
)

type sysFuzzCursor struct {
	b   []byte
	pos int
}

func (c *sysFuzzCursor) u8() byte {
	if len(c.b) == 0 {
		return 0
	}
	v := c.b[c.pos%len(c.b)]
	c.pos++
	return v
}

func (c *sysFuzzCursor) u16() uint16 {
	return uint16(c.u8())<<8 | uint16(c.u8())
}

func (c *sysFuzzCursor) u32() uint32 {
	return uint32(c.u16())<<16 | uint32(c.u16())
}

func (c *sysFuzzCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = c.u8()
	}
	return out
}

func synthPrintASCII(c *sysFuzzCursor, maxLen int) string {
	if maxLen <= 0 || c.u8()%4 == 0 {
		return ""
	}
	n := 1 + int(c.u8())%maxLen
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = 0x21 + (c.u8() % (0x7e - 0x21 + 1))
	}
	if len(buf) == 1 && buf[0] == '-' {
		buf[0] = 'a'
	}
	return string(buf)
}

func synthSDNameToken(c *sysFuzzCursor, maxLen int, allowAt bool) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./:"
	n := 1 + int(c.u8())%maxLen
	buf := make([]byte, n)
	for i := range buf {
		buf[i] = alphabet[int(c.u8())%len(alphabet)]
	}
	if !allowAt {
		return string(buf)
	}
	return string(buf)
}

func synthSDID(c *sysFuzzCursor, idx int) string {
	iana := []string{"timeQuality", "origin", "meta"}
	if c.u8()%3 == 0 {
		return iana[(int(c.u8())+idx)%len(iana)]
	}
	prefix := synthSDNameToken(c, 12, false)
	var pen strings.Builder
	segs := 1 + int(c.u8()%3)
	for s := range segs {
		if s > 0 {
			pen.WriteByte('.')
		}
		digits := 1 + int(c.u8()%5)
		for range digits {
			pen.WriteByte('0' + (c.u8() % 10))
		}
	}
	id := prefix + "@" + pen.String()
	if len(id) > 32 {
		id = id[:32]
		if id[len(id)-1] == '.' || id[len(id)-1] == '@' {
			id = id[:len(id)-1] + "1"
		}
	}
	return id
}

func synthValidUTF8(c *sysFuzzCursor, maxLen int, injectSpecials bool) string {
	raw := c.take(int(c.u8()) % (maxLen + 1))
	s := strings.ToValidUTF8(string(raw), "語")
	if injectSpecials {
		specials := []string{`"`, `\`, `]`, `\"`, `\\`, `\]`, `\x`, " ", "\t", "\n", "αβγ", "參數"}
		if c.u8()&1 != 0 {
			s += specials[int(c.u8())%len(specials)]
		}
	}
	return s
}

func synthTimestamp(c *sysFuzzCursor) time.Time {
	year := 1970 + int(c.u8())%130
	switch c.u8() % 8 {
	case 0:
		year = 1
	case 1:
		year = 2024
	case 2:
		year = 9999
	}
	month := time.Month(1 + int(c.u8()%12))
	day := 1 + int(c.u8()%28)
	if year == 2024 && month == time.February && c.u8()&1 != 0 {
		day = 29
	}
	hour := int(c.u8() % 24)
	min := int(c.u8() % 60)
	sec := int(c.u8() % 60)

	var usec int
	switch c.u8() % 7 {
	case 0:
		usec = 0
	case 1:
		usec = (1 + int(c.u8()%9)) * 100000
	case 2:
		usec = (1 + int(c.u8()%99)) * 10000
	case 3:
		usec = (1 + int(c.u16()%999)) * 1000
	case 4:
		usec = (1 + int(c.u16()%9999)) * 100
	case 5:
		usec = (1 + int(c.u32()%99999)) * 10
	default:
		usec = int(c.u32() % 1000000)
	}

	var loc *time.Location
	switch c.u8() % 4 {
	case 0:
		loc = time.UTC
	case 1:
		offMin := 1 + int(c.u16()%(23*60+59))
		loc = time.FixedZone("pos", offMin*60)
	case 2:
		offMin := 1 + int(c.u16()%(23*60+59))
		loc = time.FixedZone("neg", -offMin*60)
	default:
		loc = time.FixedZone("utc0", 0)
	}

	return time.Date(year, month, day, hour, min, sec, usec*1000, loc)
}

func rawHasInvalidRFC5424SDEscape(raw []byte) bool {
	inQuotes := false
	for i := 0; i < len(raw); i++ {
		if !inQuotes {
			if i > 0 && raw[i-1] == '=' && raw[i] == '"' {
				inQuotes = true
			}
			continue
		}
		if raw[i] == '\\' {
			if i+1 >= len(raw) {
				return true
			}
			next := raw[i+1]
			if next != '"' && next != '\\' && next != ']' {
				return true
			}
			i++
			continue
		}
		if raw[i] == '"' {
			inQuotes = false
		}
	}
	return false
}

func isStrictRFC5424Wire(raw []byte) bool {
	if len(raw) < 4 || raw[0] != '<' {
		return false
	}
	gt := bytes.IndexByte(raw, '>')
	if gt < 2 || gt > 4 {
		return false
	}
	priDigits := raw[1:gt]
	if len(priDigits) > 1 && priDigits[0] == '0' {
		return false
	}
	pri := 0
	for _, d := range priDigits {
		if d < '0' || d > '9' {
			return false
		}
		pri = pri*10 + int(d-'0')
	}
	if pri > 191 {
		return false
	}
	rest := raw[gt+1:]
	if len(rest) < 2 || rest[0] != '1' || rest[1] != ' ' {
		return false
	}
	rest = rest[2:]

	maxCaps := [5]int{64, 255, 48, 128, 32}
	var toks [5][]byte
	for idx := range 5 {
		sp := bytes.IndexByte(rest, ' ')
		if sp <= 0 {
			return false
		}
		tok := rest[:sp]
		if idx > 0 && len(tok) > maxCaps[idx] {
			return false
		}
		for _, ch := range tok {
			if ch < 0x21 || ch > 0x7e {
				return false
			}
		}
		toks[idx] = tok
		rest = rest[sp+1:]
	}

	ts := string(toks[0])
	if ts != "-" {
		if len(ts) < 20 || ts[4] != '-' || ts[7] != '-' || ts[10] != 'T' || ts[13] != ':' || ts[16] != ':' {
			return false
		}
		for _, di := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
			if ts[di] < '0' || ts[di] > '9' {
				return false
			}
		}
		pos := 19
		if pos < len(ts) && ts[pos] == '.' {
			pos++
			fStart := pos
			for pos < len(ts) && ts[pos] >= '0' && ts[pos] <= '9' {
				pos++
			}
			if pos-fStart < 1 || pos-fStart > 6 {
				return false
			}
		}
		tz := ts[pos:]
		if tz != "Z" {
			if len(tz) != 6 || (tz[0] != '+' && tz[0] != '-') || tz[3] != ':' {
				return false
			}
			for _, di := range [...]int{1, 2, 4, 5} {
				if tz[di] < '0' || tz[di] > '9' {
					return false
				}
			}
			hh := int(tz[1]-'0')*10 + int(tz[2]-'0')
			mm := int(tz[4]-'0')*10 + int(tz[5]-'0')
			if hh > 23 || mm > 59 {
				return false
			}
		}
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			return false
		}
	}

	if len(rest) == 0 {
		return false
	}
	var afterSD []byte
	if rest[0] == '-' {
		afterSD = rest[1:]
	} else if rest[0] == '[' {
		seen := make(map[string]struct{})
		i := 0
		for i < len(rest) && rest[i] == '[' {
			i++
			idStart := i
			for i < len(rest) && rest[i] >= 0x21 && rest[i] <= 0x7e && rest[i] != '=' && rest[i] != ' ' && rest[i] != ']' && rest[i] != '"' {
				i++
			}
			if i == idStart || i-idStart > 32 {
				return false
			}
			id := string(rest[idStart:i])
			if at := strings.IndexByte(id, '@'); at >= 0 {
				name, pen := id[:at], id[at+1:]
				if name == "" || pen == "" || strings.ContainsRune(pen, '@') {
					return false
				}
				for seg := range strings.SplitSeq(pen, ".") {
					if seg == "" {
						return false
					}
					for k := range len(seg) {
						if seg[k] < '0' || seg[k] > '9' {
							return false
						}
					}
				}
			}
			if _, dup := seen[id]; dup {
				return false
			}
			seen[id] = struct{}{}

			for i < len(rest) && rest[i] == ' ' {
				i++
				nStart := i
				for i < len(rest) && rest[i] >= 0x21 && rest[i] <= 0x7e && rest[i] != '=' && rest[i] != ' ' && rest[i] != ']' && rest[i] != '"' {
					i++
				}
				if i == nStart || i-nStart > 32 || i+1 >= len(rest) || rest[i] != '=' || rest[i+1] != '"' {
					return false
				}
				i += 2
				vStart := i
				closed := false
				for i < len(rest) {
					if rest[i] == '\\' {
						if i+1 >= len(rest) {
							return false
						}
						i += 2
						continue
					}
					if rest[i] == '"' {
						if !utf8.Valid(rest[vStart:i]) {
							return false
						}
						i++
						closed = true
						break
					}
					if rest[i] == ']' {
						return false
					}
					i++
				}
				if !closed {
					return false
				}
			}
			if i >= len(rest) || rest[i] != ']' {
				return false
			}
			i++
		}
		afterSD = rest[i:]
	} else {
		return false
	}

	if len(afterSD) == 0 {
		return true
	}
	if afterSD[0] != ' ' {
		return false
	}
	payload := afterSD[1:]
	if bytes.HasPrefix(payload, []byte{0xef, 0xbb, 0xbf}) && !utf8.Valid(payload[3:]) {
		return false
	}
	return true
}

func FuzzDiffRFC5424WireAndMarshal(f *testing.F) {
	seeds := []string{
		`<34>1 2026-10-11T22:14:15.003Z mymachine.example.com su - ID47 -` + " \xef\xbb\xbf'su root' failed",
		`<165>1 2026-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] An application event log entry...`,
		`<14>1 2026-04-05T12:34:56.789123+08:00 host01 app 42 MSG1 [meta@32473 esc="quote=\"a\" slash=\\ end=\]" empty=""][timeQuality tzKnown="1"] hello 世界`,
		`<0>1 2026-01-01T00:00:00Z - - - - -`,
		`<191>1 - host app proc mid [origin] trailing msg`,
		`<14>1 2026-12-02T19:40:00.123456789Z host app - - - nanosecond`,
		`<14>1 2026-12-02T19:40:00Z host app - - [id@1 k="\x"] invalid-escape`,
		`<14>1 2026-12-02T19:40:00Z host app - - [id@1 k="un]esc"] unescaped-bracket`,
		`<01>1 2026-12-02T19:40:00Z host app - - - leading-zero-pri`,
		`<999>1 2026-12-02T19:40:00Z host app - - - high-pri`,
		`<14>Oct  5 22:14:15 edge-gw sshd[42]: rfc3164 message`,
		"00110002Bb\ufeff",
		``,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		var cjRaw rfc5424.Message
		cjErr := cjRaw.UnmarshalBinary(raw)
		stRaw, stErr := syslogtest.ParseMessage(raw)

		if stErr == nil && stRaw.Format == syslogtest.FormatRFC5424 {
			if stRaw.Timestamp.IsZero() {
				if cjErr == nil {
					t.Fatalf("crewjam unexpectedly accepted NILVALUE timestamp on %q", raw)
				}
			} else {
				if cjErr != nil {
					t.Fatalf("crewjam rejected strict RFC 5424 message %q accepted by syslogtest: %v", raw, cjErr)
				}
				if int(cjRaw.Priority) != stRaw.PRI() {
					t.Fatalf("Part B PRI = %d vs %d on %q", cjRaw.Priority, stRaw.PRI(), raw)
				}
				if !cjRaw.Timestamp.Equal(stRaw.Timestamp) {
					t.Fatalf("Part B Timestamp = %v vs %v on %q", cjRaw.Timestamp, stRaw.Timestamp, raw)
				}
				if cjRaw.Hostname != stRaw.Hostname || cjRaw.AppName != stRaw.AppName || cjRaw.ProcessID != stRaw.ProcID || cjRaw.MessageID != stRaw.MsgID {
					t.Fatalf("Part B header mismatch: cj=(%q,%q,%q,%q) st=(%q,%q,%q,%q)",
						cjRaw.Hostname, cjRaw.AppName, cjRaw.ProcessID, cjRaw.MessageID,
						stRaw.Hostname, stRaw.AppName, stRaw.ProcID, stRaw.MsgID)
				}
				if len(cjRaw.StructuredData) != len(stRaw.StructuredData) {
					t.Fatalf("Part B len(SD) = %d vs %d on %q", len(cjRaw.StructuredData), len(stRaw.StructuredData), raw)
				}
				hasInvalidEsc := rawHasInvalidRFC5424SDEscape(raw)
				for i, el := range stRaw.StructuredData {
					cel := cjRaw.StructuredData[i]
					if cel.ID != el.ID || len(cel.Parameters) != len(el.Params) {
						t.Fatalf("Part B SD[%d] header mismatch: cj=%+v st=%+v", i, cel, el)
					}
					for j, p := range el.Params {
						cp := cel.Parameters[j]
						if cp.Name != p.Name {
							t.Fatalf("Part B SD[%d].Param[%d].Name = %q vs %q", i, j, cp.Name, p.Name)
						}
						if !hasInvalidEsc && cp.Value != p.Value {
							t.Fatalf("Part B SD[%d].Param[%d].Value = %q vs %q on %q", i, j, cp.Value, p.Value, raw)
						}
					}
				}
				wantCJMsg := stRaw.Msg
				if stRaw.HasBOM {
					wantCJMsg = "\xef\xbb\xbf" + stRaw.Msg
				}
				if string(cjRaw.Message) != wantCJMsg {
					t.Fatalf("Part B Msg = %q vs %q (hasBOM=%v) on %q", string(cjRaw.Message), wantCJMsg, stRaw.HasBOM, raw)
				}
			}
		} else if cjErr == nil && isStrictRFC5424Wire(raw) {
			t.Fatalf("syslogtest rejected strict RFC 5424 wire %q accepted by crewjam: err=%v format=%v", raw, stErr, stRaw.Format)
		}

		cur := &sysFuzzCursor{b: raw}
		fac := syslogtest.Facility(cur.u8() % 24)
		sev := syslogtest.Severity(cur.u8() % 8)
		pri := rfc5424.Priority(int(fac)*8 + int(sev))
		ts := synthTimestamp(cur)
		host := synthPrintASCII(cur, 64)
		app := synthPrintASCII(cur, 48)
		proc := synthPrintASCII(cur, 64)
		msgID := synthPrintASCII(cur, 32)

		sdCount := int(cur.u8() % 4)
		usedIDs := make([]string, 0, sdCount)
		var cjSD []rfc5424.StructuredData
		var wantSD []syslogtest.SDElement
		for i := range sdCount {
			id := synthSDID(cur, i)
			if slices.Contains(usedIDs, id) {
				continue
			}
			usedIDs = append(usedIDs, id)
			pCount := int(cur.u8() % 4)
			var cjParams []rfc5424.SDParam
			var wantParams []syslogtest.SDParam
			for range pCount {
				pName := synthSDNameToken(cur, 20, false)
				pVal := synthValidUTF8(cur, 32, true)
				cjParams = append(cjParams, rfc5424.SDParam{Name: pName, Value: pVal})
				wantParams = append(wantParams, syslogtest.SDParam{Name: pName, Value: pVal})
			}
			cjSD = append(cjSD, rfc5424.StructuredData{ID: id, Parameters: cjParams})
			wantSD = append(wantSD, syslogtest.SDElement{ID: id, Params: wantParams})
		}

		var msgBytes []byte
		var wantHasBOM bool
		var wantMsg string
		switch cur.u8() % 4 {
		case 0:
			msgBytes = nil
			wantHasBOM = false
			wantMsg = ""
		case 1:
			u := synthValidUTF8(cur, 64, true)
			msgBytes = append([]byte{0xef, 0xbb, 0xbf}, u...)
			wantHasBOM = true
			wantMsg = u
		case 2:
			u := strings.TrimLeft(synthValidUTF8(cur, 64, true), "\ufeff")
			if u == "" {
				u = "plain"
			}
			msgBytes = []byte(u)
			wantHasBOM = false
			wantMsg = u
		default:
			b := cur.take(1 + int(cur.u8()%48))
			if bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}) {
				b[0] = 0xee
			}
			msgBytes = b
			wantHasBOM = false
			wantMsg = string(b)
		}

		cm := rfc5424.Message{
			Priority:       pri,
			Timestamp:      ts,
			Hostname:       host,
			AppName:        app,
			ProcessID:      proc,
			MessageID:      msgID,
			StructuredData: cjSD,
			Message:        msgBytes,
		}

		wire, err := cm.MarshalBinary()
		if err != nil {
			t.Fatalf("Part A crewjam MarshalBinary failed on %+v: %v", cm, err)
		}

		parsed, err := syslogtest.ParseMessage(wire)
		if err != nil || parsed.ParseErr != nil {
			t.Fatalf("Part A syslogtest.ParseMessage(%q) failed: err=%v parseErr=%v", wire, err, parsed.ParseErr)
		}
		if parsed.Format != syslogtest.FormatRFC5424 {
			t.Fatalf("Part A Format = %v, want FormatRFC5424", parsed.Format)
		}
		gt := bytes.IndexByte(wire, '>')
		if gt < 0 || gt+2 >= len(wire) || wire[gt+1] != '1' || wire[gt+2] != ' ' {
			t.Fatalf("Part A wire missing version 1: %q", wire)
		}
		if parsed.Facility != fac || parsed.Severity != sev || parsed.PRI() != int(pri) {
			t.Fatalf("Part A PRI/Fac/Sev = (%d,%v,%v), want (%d,%v,%v)",
				parsed.PRI(), parsed.Facility, parsed.Severity, pri, fac, sev)
		}
		if !parsed.Timestamp.Equal(ts) {
			t.Fatalf("Part A Timestamp = %v, want %v (wire=%q)", parsed.Timestamp, ts, wire)
		}
		if parsed.Hostname != host || parsed.AppName != app || parsed.ProcID != proc || parsed.MsgID != msgID {
			t.Fatalf("Part A header = (%q,%q,%q,%q), want (%q,%q,%q,%q)",
				parsed.Hostname, parsed.AppName, parsed.ProcID, parsed.MsgID,
				host, app, proc, msgID)
		}
		if len(parsed.StructuredData) != len(wantSD) {
			t.Fatalf("Part A len(SD) = %d, want %d (wire=%q)", len(parsed.StructuredData), len(wantSD), wire)
		}
		for i := range wantSD {
			if parsed.StructuredData[i].ID != wantSD[i].ID || !slices.Equal(parsed.StructuredData[i].Params, wantSD[i].Params) {
				t.Fatalf("Part A SD[%d] = %+v, want %+v", i, parsed.StructuredData[i], wantSD[i])
			}
		}
		if parsed.HasBOM != wantHasBOM || parsed.Msg != wantMsg {
			t.Fatalf("Part A Msg = (hasBOM=%v, %q), want (hasBOM=%v, %q)",
				parsed.HasBOM, parsed.Msg, wantHasBOM, wantMsg)
		}
	})
}
