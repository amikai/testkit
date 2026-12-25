package imap_test

import (
	"bufio"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/amikai/testkit/wiretest"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 2971 section 3.1/4 defines id_response ::= "ID" SPACE id_params_list
// where id_params_list is either a parenthesized list or NIL. imapclient.readID
// calls dec.ExpectNIL() first, which records an error on dec when the response
// starts with "(" and fails every non-NIL ID response.
func TestGoIMAPIDResponseList(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-imap v2.0.0-beta.10, not reported yet: imapclient.ID fails on every non-NIL RFC 2971 ID response")
	}
	client := dialIMAP(t, "* OK [CAPABILITY IMAP4rev1 ID] Ready\r\n", func(w io.Writer, tag, line string) {
		if strings.Contains(line, " ID ") {
			io.WriteString(w, "* ID (\"name\" \"Dovecot\" \"version\" \"2.3\")\r\n")
			io.WriteString(w, tag+" OK ID completed\r\n")
		}
	})

	id, err := client.ID(&imap.IDData{Name: "test"}).Wait()
	require.NoError(t, err)
	assert.Equal(t, "Dovecot", id.Name)
	assert.Equal(t, "2.3", id.Version)
}

// RFC 4731 section 4 and RFC 9051 section 9 define search-correlator as
// optional in esearch-response:
//
//	esearch-response = "ESEARCH" [search-correlator] [SP "UID"] *(SP search-return-data)
//
// handleESearch consumes the SP after "ESEARCH" before calling
// readESearchResponse, which then calls dec.SP() again and returns early,
// failing on every ESEARCH response that omits the optional (TAG ...) pair.
func TestGoIMAPESearchWithoutCorrelator(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-imap v2.0.0-beta.10, not reported yet: imapclient fails on valid ESEARCH responses without the optional (TAG ...) correlator")
	}
	client := dialIMAP(t, "* OK [CAPABILITY IMAP4rev2] Ready\r\n", func(w io.Writer, tag, line string) {
		if strings.Contains(line, " SEARCH ") {
			io.WriteString(w, "* ESEARCH UID ALL 1:5\r\n")
			io.WriteString(w, tag+" OK SEARCH completed\r\n")
		}
	})

	data, err := client.UIDSearch(&imap.SearchCriteria{}, &imap.SearchOptions{ReturnAll: true}).Wait()
	require.NoError(t, err)
	assert.Equal(t, imap.UIDSet{imap.UIDRange{Start: 1, Stop: 5}}, data.All)
}

// RFC 3501 section 5.1 and RFC 9051 section 5.1: "The case-insensitive mailbox
// name INBOX is a special name reserved to mean 'the primary mailbox for this
// user on this server'." imapclient.Status matches cmd.mailbox == data.Mailbox
// case-sensitively, dropping the server's STATUS INBOX response when the caller
// passes "inbox".
func TestGoIMAPStatusInboxCaseInsensitive(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-imap v2.0.0-beta.10, not reported yet: imapclient.Status drops STATUS INBOX responses when called with lowercase \"inbox\"")
	}
	client := dialIMAP(t, "* OK [CAPABILITY IMAP4rev1] Ready\r\n", func(w io.Writer, tag, line string) {
		if strings.Contains(line, " STATUS ") {
			io.WriteString(w, "* STATUS INBOX (MESSAGES 42)\r\n")
			io.WriteString(w, tag+" OK STATUS completed\r\n")
		}
	})

	status, err := client.Status("inbox", &imap.StatusOptions{NumMessages: true}).Wait()
	require.NoError(t, err)
	require.NotNil(t, status.NumMessages, "Status(\"inbox\") dropped the server's STATUS INBOX response")
	assert.Equal(t, uint32(42), *status.NumMessages)
}

// RFC 3501 section 4.3 / RFC 9051 section 4.3: a literal {N}\r\n has exact
// length N octets. imapwire.LiteralReader wraps io.LimitReader and returns
// io.EOF instead of io.ErrUnexpectedEOF when the connection closes after fewer
// than N bytes, so FETCH returns a truncated body with a nil error.
func TestGoIMAPTruncatedFetchLiteralErrors(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in emersion/go-imap v2.0.0-beta.10, not reported yet: imapwire.LiteralReader returns io.EOF instead of io.ErrUnexpectedEOF on truncated literals")
	}
	serverConn, clientConn := wiretest.NewPipePair()
	defer serverConn.Close()

	go func() {
		defer serverConn.Close()
		io.WriteString(serverConn, "* OK [CAPABILITY IMAP4rev1] Ready\r\n")
		r := bufio.NewReader(serverConn)
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		_ = line
		// Advertise a 100-byte literal, send only 5 bytes, and close the connection.
		io.WriteString(serverConn, "* 1 FETCH (BODY[] {100}\r\nhello")
	}()

	client := imapclient.New(clientConn, nil)
	defer client.Close()

	var seq imap.SeqSet
	seq.AddNum(1)
	cmd := client.Fetch(seq, &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{{}},
	})
	msg := cmd.Next()
	require.NotNil(t, msg)
	buf, err := msg.Collect()
	if err == nil {
		body := buf.FindBodySection(&imap.FetchItemBodySection{})
		t.Errorf("Collect returned nil error with truncated %d-byte body for a 100-byte literal", len(body))
	}
}

func dialIMAP(t *testing.T, greeting string, handle func(w io.Writer, tag, line string)) *imapclient.Client {
	t.Helper()
	serverConn, clientConn := wiretest.NewPipePair()
	t.Cleanup(func() { serverConn.Close() })

	go func() {
		defer serverConn.Close()
		io.WriteString(serverConn, greeting)
		r := bufio.NewReader(serverConn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			tag, _, _ := strings.Cut(line, " ")
			handle(serverConn, tag, line)
		}
	}()

	client := imapclient.New(clientConn, nil)
	t.Cleanup(func() { _ = client.Close() })
	return client
}
