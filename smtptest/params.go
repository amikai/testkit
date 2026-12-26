package smtptest

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parsePath parses `<keyword><path> [params]` as in "FROM:<a@b> SIZE=10"
// (RFC 5321 §4.1.2). The returned path has its angle brackets and any source
// route removed. Parameters are separated by ASCII spaces only.
func parsePath(arg, keyword string) (path string, params []string, ok bool) {
	if len(arg) < len(keyword) || !strings.EqualFold(arg[:len(keyword)], keyword) {
		return "", nil, false
	}
	rest := strings.TrimLeft(arg[len(keyword):], " ")
	if rest == "" || rest[0] != '<' {
		return "", nil, false
	}
	end := closingBracket(rest)
	if end < 0 {
		return "", nil, false
	}
	path, after := rest[1:end], rest[end+1:]
	if after != "" && after[0] != ' ' {
		return "", nil, false
	}
	if strings.HasPrefix(path, "@") {
		_, mailbox, found := strings.Cut(path, ":")
		if !found || mailbox == "" {
			return "", nil, false
		}
		path = mailbox
	}
	for p := range strings.SplitSeq(after, " ") {
		if p != "" {
			params = append(params, p)
		}
	}
	return path, params, true
}

func closingBracket(s string) int {
	quoted := false
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && c == '>':
			return i
		}
	}
	return -1
}

// quotedLocalPart returns the length of the leading Quoted-string local part of
// s (RFC 5321 §4.1.2), or 0 if s does not start with one followed by '@'.
func quotedLocalPart(s string) int {
	if s == "" || s[0] != '"' {
		return 0
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			if strings.HasPrefix(s[i+1:], "@") {
				return i + 1
			}
			return 0
		}
	}
	return 0
}

func looksLikeMailbox(s string) bool {
	n := quotedLocalPart(s)
	return printableToken(strings.ReplaceAll(s[:n], " ", "")+s[n:]) && strings.Contains(s, "@")
}

// looksLikeUTF8Mailbox reports whether s is a syntactically plausible mailbox
// under RFC 6531 (valid UTF-8 containing '@', with printable ASCII and
// non-control, non-whitespace UTF-8 non-ASCII runes, plus ASCII spaces inside a
// quoted local part) and whether it contains any non-ASCII rune requiring the
// SMTPUTF8 MAIL parameter.
func looksLikeUTF8Mailbox(s string) (ok, hasNonASCII bool) {
	if s == "" || !utf8.ValidString(s) || !strings.Contains(s, "@") {
		return false, false
	}
	quoted := quotedLocalPart(s)
	for i, r := range s {
		if r < 0x80 {
			if r < ' ' || r == ' ' && i >= quoted || r == 0x7f {
				return false, false
			}
			continue
		}
		hasNonASCII = true
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false, false
		}
	}
	return true, hasNonASCII
}

// parseBDATArg parses `<chunk-size> [LAST]` (RFC 3030 §2) separated by ASCII
// spaces.
func parseBDATArg(arg string) (size int64, last, ok bool) {
	var parts []string
	for p := range strings.SplitSeq(arg, " ") {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 || len(parts) > 2 || !allDigits(parts[0]) {
		return 0, false, false
	}
	n, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || n < 0 {
		return 0, false, false
	}
	if len(parts) == 2 {
		if !strings.EqualFold(parts[1], "LAST") {
			return 0, false, false
		}
		last = true
	}
	return n, last, true
}

func printableToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// validXtext reports whether s is RFC 3461 §4 xtext.
func validXtext(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			if i+2 >= len(s) || !isUpperHex(s[i+1]) || !isUpperHex(s[i+2]) {
				return false
			}
			i += 2
		case c < '!' || c > '~' || c == '=':
			return false
		}
	}
	return true
}

func isUpperHex(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'F'
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
