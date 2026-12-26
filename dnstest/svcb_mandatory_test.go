package dnstest

import "testing"

func TestRecordSVCBRawMandatoryValidationPanics(t *testing.T) {
	t.Parallel()
	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}

	assertPanics("empty", func() {
		RecordSVCB("example.com", 1, ".", 60, SvcParam{Key: SvcParamMandatory})
	})
	assertPanics("odd_len", func() {
		RecordSVCB("example.com", 1, ".", 60, SvcPort(443), SvcParam{Key: SvcParamMandatory, Value: []byte{0x00, 0x03, 0xFF}})
	})
	assertPanics("self_key0", func() {
		RecordSVCB("example.com", 1, ".", 60, SvcParam{Key: SvcParamMandatory, Value: []byte{0x00, 0x00}})
	})
	assertPanics("unsorted", func() {
		RecordSVCB("example.com", 1, ".", 60, SvcALPN("h2"), SvcPort(443), SvcParam{Key: SvcParamMandatory, Value: []byte{0x00, 0x03, 0x00, 0x01}})
	})
}

func TestRecordSVCBNoDefaultALPNRequiresALPN(t *testing.T) {
	t.Parallel()

	RecordHTTPS("example.com", 1, ".", 60, SvcNoDefaultALPN(), SvcALPN("h3"))
	for name, build := range map[string]func(string, uint16, string, uint32, ...SvcParam) Record{
		"RecordHTTPS": RecordHTTPS,
		"RecordSVCB":  RecordSVCB,
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s accepted no-default-alpn without alpn", name)
				}
			}()
			build("example.com", 1, ".", 60, SvcNoDefaultALPN(), SvcPort(443))
		}()
	}
}
