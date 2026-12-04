package smtptest

import "strings"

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

func looksLikeMailbox(s string) bool {
	return printableToken(s) && strings.Contains(s, "@")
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
