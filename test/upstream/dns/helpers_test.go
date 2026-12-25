package dns_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/amikai/testkit/dnstest"
)

// answerOtherName makes srv answer every query with the question and the
// record of another name. RFC 5452 section 9.1 tells resolvers to discard such a
// response.
func answerOtherName(t *testing.T, srv *dnstest.Server) {
	t.Helper()
	const other = "other.example.net."
	srv.SetOnQuery(func(ex *dnstest.Exchange) {
		m := ex.Response
		m.Header.RCode = dnstest.RCodeNoError
		m.Questions = []dnstest.Question{{Name: other, Type: dnstest.TypeA, Class: dnstest.ClassIN}}
		m.Answers = []dnstest.Record{dnstest.RecordA(other, "203.0.113.66", 60)}
		raw, err := m.MarshalBinary()
		if assert.NoError(t, err) {
			ex.SendRaw(raw)
		}
	})
}
