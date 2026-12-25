package tacacstest

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestReadPacketFrameRejectsOversizedUint32Length(t *testing.T) {
	t.Parallel()
	hdr := Header{
		Version:   VersionByte(MajorVersion, MinorVersionDefault),
		Type:      TypeAuthentication,
		SeqNo:     1,
		SessionID: 1,
		Length:    0xFFFFFFF8,
	}
	raw := hdr.Bytes()
	_, _, err := ReadPacketFrame(bytes.NewReader(raw[:]), ^uint32(0))
	want := ErrTruncatedPacket
	if uint64(hdr.Length) > uint64(math.MaxInt-HeaderLength) {
		want = ErrBodyTooLarge
	}
	if !errors.Is(err, want) {
		t.Fatalf("ReadPacketFrame(0xFFFFFFF8) err = %v, want %v", err, want)
	}
}
