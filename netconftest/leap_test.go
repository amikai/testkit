package netconftest_test

import (
	"testing"

	"github.com/amikai/testkit/netconftest"
)

func TestReplayLeapSecondOrdering(t *testing.T) {
	for _, tc := range []struct{ name, start, stop, want string }{
		{"midnight_after_leap", "2016-12-31T23:59:60Z", "2017-01-01T00:00:00Z", "operation-failed"},
		{"midnight_after_fractional_leap_with_offset", "2017-01-01T05:29:60.9+05:30", "2017-01-01T00:00:00.1Z", "operation-failed"},
		{"fractional_leap_before_midnight", "2017-01-01T00:00:00.1Z", "2016-12-31T23:59:60.9Z", "bad-element"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkReplay(t, tc.start, tc.stop, tc.want)
		})
	}
}

func TestReplayRejectsUnscheduledLeapSecond(t *testing.T) {
	for _, tc := range []struct{ name, start string }{
		{"wrong_utc_minute", "2016-12-31T23:58:60Z"},
		{"no_leap_at_utc_month_end", "2020-01-31T23:59:60Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkReplay(t, tc.start, "", "invalid-value")
		})
	}
}

func TestReplayBoundsAndPrecision(t *testing.T) {
	for _, tc := range []struct{ name, start, stop string }{
		{"forward_below_nanosecond", "2020-01-01T00:00:00.1234567891Z", "2020-01-01T00:00:00.1234567892Z"},
		{"maximum_offset_and_lowercase", "2020-01-01t00:00:00.25+23:59", "2020-01-01T00:00:00z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkReplay(t, tc.start, tc.stop, "operation-failed")
		})
	}
}

func checkReplay(t *testing.T, start, stop, want string) {
	t.Helper()
	srv := netconftest.NewTestServer(t)
	c := open(t, srv)
	const ns = "urn:ietf:params:xml:ns:netconf:notification:1.0"
	op := `<create-subscription xmlns="` + ns + `"><startTime>` + start + `</startTime>`
	if stop != "" {
		op += `<stopTime>` + stop + `</stopTime>`
	}
	c.rpc(op+`</create-subscription>`).err(t, want)
}
