package dnstest

import (
	"bytes"
	"errors"
	"testing"
)

func TestParseMessageExpandsCompressedSRVTarget(t *testing.T) {
	t.Parallel()

	wire := []byte{
		0, 1, 0x80, 0, 0, 1, 0, 1, 0, 0, 0, 0,
		1, 'a', 4, 't', 'e', 's', 't', 0, 0, 33, 0, 1, // question at offset 12
		0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 8, // answer header
		0, 1, 0, 2, 0, 80, 0xC0, 12, // priority, weight, port, target
	}
	msg, err := ParseMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	want := RecordSRV("a.test", SRV{Target: "a.test", Priority: 1, Weight: 2, Port: 80}, 60).Data
	if got := msg.Answers[0].Data; !bytes.Equal(got, want) {
		t.Fatalf("SRV data = %x, want %x", got, want)
	}

	noTarget := bytes.Clone(wire[:len(wire)-2])
	noTarget[len(noTarget)-7] = 6 // RDLENGTH
	if _, err := ParseMessage(noTarget); !errors.Is(err, ErrTruncatedPacket) {
		t.Fatalf("SRV without a target: err = %v, want ErrTruncatedPacket", err)
	}
}
