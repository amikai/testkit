package netconftest_test

import (
	"encoding/xml"
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestReplayLeapSecondChronologicalOrder(t *testing.T) {
	const ns = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	cases := []struct {
		name      string
		start     string
		stop      string
		wantTag   string
		wantLocal string
	}{
		{
			name:    "leap_second_to_next_second_is_valid_forward_range",
			start:   "2016-12-31T23:59:60Z",
			stop:    "2017-01-01T00:00:00Z",
			wantTag: "operation-failed",
		},
		{
			name:    "fractional_leap_second_to_smaller_fraction_of_next_second",
			start:   "2016-12-31T23:59:60.5Z",
			stop:    "2017-01-01T00:00:00.1Z",
			wantTag: "operation-failed",
		},
		{
			name:      "next_second_to_earlier_leap_second_is_reversed",
			start:     "2017-01-01T00:00:00.1Z",
			stop:      "2016-12-31T23:59:60.5Z",
			wantTag:   "bad-element",
			wantLocal: "stopTime",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := netconftest.NewTestServer(t)
			c := open(t, srv)
			r := c.rpc(`<create-subscription xmlns="` + ns + `">` +
				`<startTime>` + tc.start + `</startTime>` +
				`<stopTime>` + tc.stop + `</stopTime>` +
				`</create-subscription>`)
			r.err(t, tc.wantTag)
			if tc.wantLocal != "" {
				if got := badElementQName(t, r.raw); got != (xml.Name{Space: ns, Local: tc.wantLocal}) {
					t.Errorf("bad-element = %v, want {%s}%s", got, ns, tc.wantLocal)
				}
			}
		})
	}
}
