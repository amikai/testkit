package tacacstest

import (
	"bytes"
	"errors"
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
	if _, _, err := ReadPacketFrame(bytes.NewReader(raw[:]), ^uint32(0)); !errors.Is(err, ErrBodyTooLarge) && err == nil {
		t.Fatal("expected error for oversized 0xFFFFFFF8 body length")
	}
}
