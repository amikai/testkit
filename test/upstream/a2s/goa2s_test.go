package a2s_test

import (
	"encoding/binary"
	"hash/crc32"
	"net"
	"os"
	"testing"
	"time"

	"github.com/rumblefrog/go-a2s"
	"github.com/stretchr/testify/require"
)

// rules is an A2S_RULES response with two rules, and compressedRules is the same
// after bzip2.
const (
	rules           = "\xff\xff\xff\xffE\x02\x00mp_friendlyfire\x000\x00sv_gravity\x00800\x00"
	compressedRules = "\x42\x5a\x68\x39\x31\x41\x59\x26\x53\x59\x5d\x08\xa4\x1f\x00\x00\x14\x4f\x80\xd0\x00\x40\x40\x02\x00\x00\x00\xa7\xa7\x5d\x20\x00\x00\xa0\x00\x22\x23\x43\x20\x01" +
		"\xa7\xa8\x51\xa3\x20\x68\xd3\x23\x49\xf8\x46\x44\xa8\x6a\x65\xc0\xcc\xfe\x5b\x05\x0d\xa6\xe9\xa6\xed\x56\x47\xe6\x00\x39\x3e\x2e\xe4\x8a\x70\xa1\x20\xba\x11\x48\x3e"
)

// Valve's description of server queries: a response can be "compressed with bzip2
// before being cut and sent". The parts have to be joined before they are
// decompressed. The client joins them, but then passes the first packet, header
// included, to bzip2 instead of the joined payload.
func TestA2SCompressedSplitResponse(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in rumblefrog/go-a2s v1.0.3, not reported yet: a compressed response in several packets cannot be read")
	}
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	go func() {
		_, addr, err := server.ReadFrom(make([]byte, 1400))
		if err != nil {
			return
		}
		payload := binary.LittleEndian.AppendUint32(nil, uint32(len(rules)))
		payload = binary.LittleEndian.AppendUint32(payload, crc32.ChecksumIEEE([]byte(rules)))
		payload = append(payload, compressedRules...)
		half := len(payload) / 2
		for number, part := range [][]byte{payload[:half], payload[half:]} {
			packet := []byte("\xfe\xff\xff\xff" + "\x01\x00\x00\x80") // split, ID 1, compressed
			packet = append(packet, 2, byte(number))
			packet = binary.LittleEndian.AppendUint16(packet, 1248) // maximum packet size
			_, _ = server.WriteTo(append(packet, part...), addr)
		}
	}()

	client, err := a2s.NewClient(server.LocalAddr().String(), a2s.TimeoutOption(2*time.Second))
	require.NoError(t, err)
	defer client.Close()
	info, err := client.QueryRules()
	require.NoError(t, err)
	require.Equal(t, map[string]string{"mp_friendlyfire": "0", "sv_gravity": "800"}, info.Rules)
}
