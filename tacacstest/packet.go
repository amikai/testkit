package tacacstest

import (
	"bytes"
	"crypto/md5"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// HeaderLength is the fixed RFC 8907 TACACS+ header length in bytes.
	HeaderLength = 12

	// MaxBodyLength is the default maximum accepted TACACS+ body length.
	MaxBodyLength = 65535

	// MajorVersion is the TACACS+ major version (0x0c = 12).
	MajorVersion = 0x0c
	// MinorVersionDefault is the default TACACS+ minor version (0x00).
	MinorVersionDefault = 0x00
	// MinorVersionOne is TACACS+ minor version 1 (0x01) for PAP/CHAP/MS-CHAP.
	MinorVersionOne = 0x01
)

// PacketType identifies the TACACS+ packet type in the header.
type PacketType uint8

const (
	TypeAuthentication PacketType = 0x01
	TypeAuthorization  PacketType = 0x02
	TypeAccounting     PacketType = 0x03
)

// String returns the human-readable name of t.
func (t PacketType) String() string {
	switch t {
	case TypeAuthentication:
		return "Authentication"
	case TypeAuthorization:
		return "Authorization"
	case TypeAccounting:
		return "Accounting"
	default:
		return fmt.Sprintf("PacketType(0x%02x)", uint8(t))
	}
}

// Header flags (RFC 8907 §4.1).
const (
	FlagUnencrypted   uint8 = 0x01
	FlagSingleConnect uint8 = 0x04
)

// AuthenAction identifies the authentication action (RFC 8907 §5.1).
type AuthenAction uint8

const (
	AuthenActionLogin    AuthenAction = 0x01
	AuthenActionChPass   AuthenAction = 0x02
	AuthenActionSendAuth AuthenAction = 0x04
)

// AuthenType identifies the authentication method (RFC 8907 §5.1).
type AuthenType uint8

const (
	AuthenTypeASCII    AuthenType = 0x01
	AuthenTypePAP      AuthenType = 0x02
	AuthenTypeCHAP     AuthenType = 0x03
	AuthenTypeARAP     AuthenType = 0x04
	AuthenTypeMSCHAP   AuthenType = 0x05
	AuthenTypeMSCHAPv2 AuthenType = 0x06
)

// AuthenService identifies the requested service (RFC 8907 §5.1).
type AuthenService uint8

const (
	AuthenServiceNone    AuthenService = 0x00
	AuthenServiceLogin   AuthenService = 0x01
	AuthenServiceEnable  AuthenService = 0x02
	AuthenServicePPP     AuthenService = 0x03
	AuthenServicePT      AuthenService = 0x05
	AuthenServiceRCMD    AuthenService = 0x06
	AuthenServiceX25     AuthenService = 0x07
	AuthenServiceNASI    AuthenService = 0x08
	AuthenServiceFWProxy AuthenService = 0x09
)

// AuthenStatus identifies the authentication reply status (RFC 8907 §5.2).
type AuthenStatus uint8

const (
	AuthenStatusPass    AuthenStatus = 0x01
	AuthenStatusFail    AuthenStatus = 0x02
	AuthenStatusGetData AuthenStatus = 0x03
	AuthenStatusGetUser AuthenStatus = 0x04
	AuthenStatusGetPass AuthenStatus = 0x05
	AuthenStatusRestart AuthenStatus = 0x06
	AuthenStatusError   AuthenStatus = 0x07
	AuthenStatusFollow  AuthenStatus = 0x21
)

// Authentication reply and continue flags.
const (
	AuthenReplyFlagNoEcho   uint8 = 0x01
	AuthenContinueFlagAbort uint8 = 0x01
)

// AuthorStatus identifies the authorization response status (RFC 8907 §6.2).
type AuthorStatus uint8

const (
	AuthorStatusPassAdd  AuthorStatus = 0x01
	AuthorStatusPassRepl AuthorStatus = 0x02
	AuthorStatusFail     AuthorStatus = 0x10
	AuthorStatusError    AuthorStatus = 0x11
	AuthorStatusFollow   AuthorStatus = 0x21
)

// AcctFlags identifies accounting request flags (RFC 8907 §7.1).
type AcctFlags uint8

const (
	AcctFlagStart    AcctFlags = 0x02
	AcctFlagStop     AcctFlags = 0x04
	AcctFlagWatchdog AcctFlags = 0x08
)

// AcctStatus identifies the accounting reply status (RFC 8907 §7.2).
type AcctStatus uint8

const (
	AcctStatusSuccess AcctStatus = 0x01
	AcctStatusError   AcctStatus = 0x02
	AcctStatusFollow  AcctStatus = 0x21
)

// Sentinel errors returned by packet parsing and session validation.
var (
	ErrTruncatedPacket       = errors.New("tacacstest: truncated packet")
	ErrBodyTooLarge          = errors.New("tacacstest: body exceeds maximum length")
	ErrBadVersion            = errors.New("tacacstest: bad major version")
	ErrBadPacketType         = errors.New("tacacstest: bad packet type")
	ErrInvalidLength         = errors.New("tacacstest: invalid field length")
	ErrBadSequence           = errors.New("tacacstest: bad sequence number")
	ErrUnencryptedDisallowed = errors.New("tacacstest: unencrypted flag disallowed")
	ErrUnencryptedRequired   = errors.New("tacacstest: unencrypted flag required over TLS")
	ErrSessionNotFound       = errors.New("tacacstest: session not found")
)

// VersionByte combines major and minor versions into the RFC 8907 header byte.
func VersionByte(major, minor uint8) uint8 {
	return (major << 4) | (minor & 0x0f)
}

// Header is the 12-byte RFC 8907 TACACS+ packet header.
type Header struct {
	Version   uint8
	Type      PacketType
	SeqNo     uint8
	Flags     uint8
	SessionID uint32
	Length    uint32
}

// Major returns the 4-bit major version.
func (h Header) Major() uint8 { return h.Version >> 4 }

// Minor returns the 4-bit minor version.
func (h Header) Minor() uint8 { return h.Version & 0x0f }

// Bytes serializes h into a 12-byte slice.
func (h Header) Bytes() []byte {
	out := make([]byte, HeaderLength)
	out[0] = h.Version
	out[1] = uint8(h.Type)
	out[2] = h.SeqNo
	out[3] = h.Flags
	binary.BigEndian.PutUint32(out[4:8], h.SessionID)
	binary.BigEndian.PutUint32(out[8:12], h.Length)
	return out
}

// ParseHeader parses a 12-byte TACACS+ header from b, validating [MajorVersion]
// and packet type (minor version is not validated). Trailing bytes after the
// 12-byte header are ignored.
func ParseHeader(b []byte) (Header, error) {
	hdr, err := parseHeaderRaw(b)
	if err != nil {
		return Header{}, err
	}
	if hdr.Major() != MajorVersion {
		return Header{}, fmt.Errorf("%w: got %d", ErrBadVersion, hdr.Major())
	}
	switch hdr.Type {
	case TypeAuthentication, TypeAuthorization, TypeAccounting:
	default:
		return Header{}, fmt.Errorf("%w: %s", ErrBadPacketType, hdr.Type)
	}
	return hdr, nil
}

func parseHeaderRaw(b []byte) (Header, error) {
	if len(b) < HeaderLength {
		return Header{}, ErrTruncatedPacket
	}
	return Header{
		Version:   b[0],
		Type:      PacketType(b[1]),
		SeqNo:     b[2],
		Flags:     b[3],
		SessionID: binary.BigEndian.Uint32(b[4:8]),
		Length:    binary.BigEndian.Uint32(b[8:12]),
	}, nil
}

// CryptBody applies RFC 8907 §4.5 MD5 pseudo-pad XOR obfuscation and returns a
// fresh slice without mutating body. If FlagUnencrypted is set in hdr.Flags,
// a copy of body is returned unmodified.
func CryptBody(hdr Header, secret string, body []byte) []byte {
	out := bytes.Clone(body)
	if len(out) == 0 || hdr.Flags&FlagUnencrypted != 0 {
		return out
	}

	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], hdr.SessionID)
	secretBytes := []byte(secret)

	var prev [md5.Size]byte
	hasPrev := false
	h := md5.New()
	for offset := 0; offset < len(out); offset += md5.Size {
		h.Reset()
		_, _ = h.Write(sid[:])
		_, _ = h.Write(secretBytes)
		_, _ = h.Write([]byte{hdr.Version, hdr.SeqNo})
		if hasPrev {
			_, _ = h.Write(prev[:])
		}
		h.Sum(prev[:0])
		hasPrev = true

		chunk := min(md5.Size, len(out)-offset)
		for i := range chunk {
			out[offset+i] ^= prev[i]
		}
	}
	return out
}

// MarshalPacket encodes hdr (setting Length to len(body)) and appends the
// optionally obfuscated body.
func MarshalPacket(hdr Header, secret string, body []byte) ([]byte, error) {
	if uint64(len(body)) > uint64(^uint32(0)) {
		return nil, ErrBodyTooLarge
	}
	hdr.Length = uint32(len(body))
	crypt := CryptBody(hdr, secret, body)
	out := make([]byte, HeaderLength+len(crypt))
	copy(out[:HeaderLength], hdr.Bytes())
	copy(out[HeaderLength:], crypt)
	return out, nil
}

// ParsePacket parses a complete TACACS+ wire frame (header + body) and
// deobfuscates the body using secret. A zero maxBody defaults to
// [MaxBodyLength] (65535). Trailing bytes beyond HeaderLength + hdr.Length are
// ignored.
func ParsePacket(wire []byte, secret string, maxBody uint32) (Header, []byte, error) {
	if maxBody == 0 {
		maxBody = MaxBodyLength
	}
	hdr, err := ParseHeader(wire)
	if err != nil {
		return Header{}, nil, err
	}
	if hdr.Length > maxBody {
		return Header{}, nil, fmt.Errorf("%w: %d > %d", ErrBodyTooLarge, hdr.Length, maxBody)
	}
	if uint64(len(wire)) < uint64(HeaderLength)+uint64(hdr.Length) {
		return Header{}, nil, ErrTruncatedPacket
	}
	body := CryptBody(hdr, secret, wire[HeaderLength:HeaderLength+int(hdr.Length)])
	return hdr, body, nil
}

// VerifyCHAP performs a constant-time check of MD5(pppID || password || challenge) == response.
func VerifyCHAP(pppID byte, password string, challenge, response []byte) bool {
	if len(response) != md5.Size {
		return false
	}
	h := md5.New()
	_, _ = h.Write([]byte{pppID})
	_, _ = h.Write([]byte(password))
	_, _ = h.Write(challenge)
	var sum [md5.Size]byte
	h.Sum(sum[:0])
	return subtle.ConstantTimeCompare(sum[:], response) == 1
}

// AuthenStart is an RFC 8907 §5.1 Authentication START packet body.
type AuthenStart struct {
	Action    AuthenAction
	PrivLevel uint8
	Type      AuthenType
	Service   AuthenService
	User      string
	Port      string
	RemAddr   string
	Data      []byte
}

// MarshalBinary serializes p into an RFC 8907 §5.1 Authentication START body.
func (p AuthenStart) MarshalBinary() ([]byte, error) {
	if len(p.User) > 255 || len(p.Port) > 255 || len(p.RemAddr) > 255 || len(p.Data) > 255 {
		return nil, ErrInvalidLength
	}
	total := 8 + len(p.User) + len(p.Port) + len(p.RemAddr) + len(p.Data)
	out := make([]byte, total)
	out[0] = uint8(p.Action)
	out[1] = p.PrivLevel
	out[2] = uint8(p.Type)
	out[3] = uint8(p.Service)
	out[4] = uint8(len(p.User))
	out[5] = uint8(len(p.Port))
	out[6] = uint8(len(p.RemAddr))
	out[7] = uint8(len(p.Data))
	off := 8
	off += copy(out[off:], p.User)
	off += copy(out[off:], p.Port)
	off += copy(out[off:], p.RemAddr)
	copy(out[off:], p.Data)
	return out, nil
}

// ParseAuthenStart parses an RFC 8907 §5.1 Authentication START body from b.
func ParseAuthenStart(b []byte) (AuthenStart, error) {
	if len(b) < 8 {
		return AuthenStart{}, ErrTruncatedPacket
	}
	userLen := int(b[4])
	portLen := int(b[5])
	remLen := int(b[6])
	dataLen := int(b[7])
	want := 8 + userLen + portLen + remLen + dataLen
	if len(b) != want {
		return AuthenStart{}, fmt.Errorf("%w: authen start got %d want %d", ErrInvalidLength, len(b), want)
	}
	off := 8
	user := string(b[off : off+userLen])
	off += userLen
	port := string(b[off : off+portLen])
	off += portLen
	remAddr := string(b[off : off+remLen])
	off += remLen
	data := bytes.Clone(b[off : off+dataLen])
	return AuthenStart{
		Action:    AuthenAction(b[0]),
		PrivLevel: b[1],
		Type:      AuthenType(b[2]),
		Service:   AuthenService(b[3]),
		User:      user,
		Port:      port,
		RemAddr:   remAddr,
		Data:      data,
	}, nil
}

// AuthenReply is an RFC 8907 §5.2 Authentication REPLY packet body.
type AuthenReply struct {
	Status    AuthenStatus
	Flags     uint8
	ServerMsg string
	Data      []byte
}

// MarshalBinary serializes p into an RFC 8907 §5.2 Authentication REPLY body.
func (p AuthenReply) MarshalBinary() ([]byte, error) {
	if len(p.ServerMsg) > 65535 || len(p.Data) > 65535 {
		return nil, ErrInvalidLength
	}
	out := make([]byte, 6+len(p.ServerMsg)+len(p.Data))
	out[0] = uint8(p.Status)
	out[1] = p.Flags
	binary.BigEndian.PutUint16(out[2:4], uint16(len(p.ServerMsg)))
	binary.BigEndian.PutUint16(out[4:6], uint16(len(p.Data)))
	off := 6
	off += copy(out[off:], p.ServerMsg)
	copy(out[off:], p.Data)
	return out, nil
}

// ParseAuthenReply parses an RFC 8907 §5.2 Authentication REPLY body from b.
func ParseAuthenReply(b []byte) (AuthenReply, error) {
	if len(b) < 6 {
		return AuthenReply{}, ErrTruncatedPacket
	}
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	dataLen := int(binary.BigEndian.Uint16(b[4:6]))
	want := 6 + msgLen + dataLen
	if len(b) != want {
		return AuthenReply{}, fmt.Errorf("%w: authen reply got %d want %d", ErrInvalidLength, len(b), want)
	}
	return AuthenReply{
		Status:    AuthenStatus(b[0]),
		Flags:     b[1],
		ServerMsg: string(b[6 : 6+msgLen]),
		Data:      bytes.Clone(b[6+msgLen : want]),
	}, nil
}

// AuthenContinue is an RFC 8907 §5.3 Authentication CONTINUE packet body.
type AuthenContinue struct {
	UserMsg string
	Data    []byte
	Flags   uint8
}

// MarshalBinary serializes p into an RFC 8907 §5.3 Authentication CONTINUE body.
func (p AuthenContinue) MarshalBinary() ([]byte, error) {
	if len(p.UserMsg) > 65535 || len(p.Data) > 65535 {
		return nil, ErrInvalidLength
	}
	out := make([]byte, 5+len(p.UserMsg)+len(p.Data))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(p.UserMsg)))
	binary.BigEndian.PutUint16(out[2:4], uint16(len(p.Data)))
	out[4] = p.Flags
	off := 5
	off += copy(out[off:], p.UserMsg)
	copy(out[off:], p.Data)
	return out, nil
}

// ParseAuthenContinue parses an RFC 8907 §5.3 Authentication CONTINUE body from b.
func ParseAuthenContinue(b []byte) (AuthenContinue, error) {
	if len(b) < 5 {
		return AuthenContinue{}, ErrTruncatedPacket
	}
	msgLen := int(binary.BigEndian.Uint16(b[0:2]))
	dataLen := int(binary.BigEndian.Uint16(b[2:4]))
	want := 5 + msgLen + dataLen
	if len(b) != want {
		return AuthenContinue{}, fmt.Errorf("%w: authen continue got %d want %d", ErrInvalidLength, len(b), want)
	}
	return AuthenContinue{
		UserMsg: string(b[5 : 5+msgLen]),
		Data:    bytes.Clone(b[5+msgLen : want]),
		Flags:   b[4],
	}, nil
}

// AuthorRequest is an RFC 8907 §6.1 Authorization REQUEST packet body.
type AuthorRequest struct {
	AuthenMethod  uint8
	PrivLevel     uint8
	AuthenType    AuthenType
	AuthenService AuthenService
	User          string
	Port          string
	RemAddr       string
	Args          []string
}

// MarshalBinary serializes p into an RFC 8907 §6.1 Authorization REQUEST body.
func (p AuthorRequest) MarshalBinary() ([]byte, error) {
	if len(p.User) > 255 || len(p.Port) > 255 || len(p.RemAddr) > 255 || len(p.Args) > 255 {
		return nil, ErrInvalidLength
	}
	argsLen := 0
	for _, a := range p.Args {
		if len(a) > 255 {
			return nil, ErrInvalidLength
		}
		argsLen += len(a)
	}
	out := make([]byte, 8+len(p.Args)+len(p.User)+len(p.Port)+len(p.RemAddr)+argsLen)
	out[0] = p.AuthenMethod
	out[1] = p.PrivLevel
	out[2] = uint8(p.AuthenType)
	out[3] = uint8(p.AuthenService)
	out[4] = uint8(len(p.User))
	out[5] = uint8(len(p.Port))
	out[6] = uint8(len(p.RemAddr))
	out[7] = uint8(len(p.Args))
	off := 8
	for _, a := range p.Args {
		out[off] = uint8(len(a))
		off++
	}
	off += copy(out[off:], p.User)
	off += copy(out[off:], p.Port)
	off += copy(out[off:], p.RemAddr)
	for _, a := range p.Args {
		off += copy(out[off:], a)
	}
	return out, nil
}

// ParseAuthorRequest parses an RFC 8907 §6.1 Authorization REQUEST body from b.
func ParseAuthorRequest(b []byte) (AuthorRequest, error) {
	if len(b) < 8 {
		return AuthorRequest{}, ErrTruncatedPacket
	}
	userLen := int(b[4])
	portLen := int(b[5])
	remLen := int(b[6])
	argCnt := int(b[7])
	if len(b) < 8+argCnt {
		return AuthorRequest{}, ErrTruncatedPacket
	}
	argLens := b[8 : 8+argCnt]
	argsTotal := 0
	for _, n := range argLens {
		argsTotal += int(n)
	}
	want := 8 + argCnt + userLen + portLen + remLen + argsTotal
	if len(b) != want {
		return AuthorRequest{}, fmt.Errorf("%w: author request got %d want %d", ErrInvalidLength, len(b), want)
	}
	off := 8 + argCnt
	user := string(b[off : off+userLen])
	off += userLen
	port := string(b[off : off+portLen])
	off += portLen
	remAddr := string(b[off : off+remLen])
	off += remLen
	var args []string
	if argCnt > 0 {
		args = make([]string, argCnt)
		for i, n := range argLens {
			args[i] = string(b[off : off+int(n)])
			off += int(n)
		}
	}
	return AuthorRequest{
		AuthenMethod:  b[0],
		PrivLevel:     b[1],
		AuthenType:    AuthenType(b[2]),
		AuthenService: AuthenService(b[3]),
		User:          user,
		Port:          port,
		RemAddr:       remAddr,
		Args:          args,
	}, nil
}

// AuthorResponse is an RFC 8907 §6.2 Authorization RESPONSE packet body.
type AuthorResponse struct {
	Status    AuthorStatus
	ServerMsg string
	Data      []byte
	Args      []string
}

// MarshalBinary serializes p into an RFC 8907 §6.2 Authorization RESPONSE body.
func (p AuthorResponse) MarshalBinary() ([]byte, error) {
	if len(p.Args) > 255 || len(p.ServerMsg) > 65535 || len(p.Data) > 65535 {
		return nil, ErrInvalidLength
	}
	argsLen := 0
	for _, a := range p.Args {
		if len(a) > 255 {
			return nil, ErrInvalidLength
		}
		argsLen += len(a)
	}
	out := make([]byte, 6+len(p.Args)+len(p.ServerMsg)+len(p.Data)+argsLen)
	out[0] = uint8(p.Status)
	out[1] = uint8(len(p.Args))
	binary.BigEndian.PutUint16(out[2:4], uint16(len(p.ServerMsg)))
	binary.BigEndian.PutUint16(out[4:6], uint16(len(p.Data)))
	off := 6
	for _, a := range p.Args {
		out[off] = uint8(len(a))
		off++
	}
	off += copy(out[off:], p.ServerMsg)
	off += copy(out[off:], p.Data)
	for _, a := range p.Args {
		off += copy(out[off:], a)
	}
	return out, nil
}

// ParseAuthorResponse parses an RFC 8907 §6.2 Authorization RESPONSE body from b.
func ParseAuthorResponse(b []byte) (AuthorResponse, error) {
	if len(b) < 6 {
		return AuthorResponse{}, ErrTruncatedPacket
	}
	argCnt := int(b[1])
	msgLen := int(binary.BigEndian.Uint16(b[2:4]))
	dataLen := int(binary.BigEndian.Uint16(b[4:6]))
	if len(b) < 6+argCnt {
		return AuthorResponse{}, ErrTruncatedPacket
	}
	argLens := b[6 : 6+argCnt]
	argsTotal := 0
	for _, n := range argLens {
		argsTotal += int(n)
	}
	want := 6 + argCnt + msgLen + dataLen + argsTotal
	if len(b) != want {
		return AuthorResponse{}, fmt.Errorf("%w: author response got %d want %d", ErrInvalidLength, len(b), want)
	}
	off := 6 + argCnt
	msg := string(b[off : off+msgLen])
	off += msgLen
	data := bytes.Clone(b[off : off+dataLen])
	off += dataLen
	var args []string
	if argCnt > 0 {
		args = make([]string, argCnt)
		for i, n := range argLens {
			args[i] = string(b[off : off+int(n)])
			off += int(n)
		}
	}
	return AuthorResponse{
		Status:    AuthorStatus(b[0]),
		ServerMsg: msg,
		Data:      data,
		Args:      args,
	}, nil
}

// AcctRequest is an RFC 8907 §7.1 Accounting REQUEST packet body.
// [Server] records Flags as received without validating RFC 8907 flag
// combination rules.
type AcctRequest struct {
	Flags         AcctFlags
	AuthenMethod  uint8
	PrivLevel     uint8
	AuthenType    AuthenType
	AuthenService AuthenService
	User          string
	Port          string
	RemAddr       string
	Args          []string
}

// MarshalBinary serializes p into an RFC 8907 §7.1 Accounting REQUEST body.
func (p AcctRequest) MarshalBinary() ([]byte, error) {
	if len(p.User) > 255 || len(p.Port) > 255 || len(p.RemAddr) > 255 || len(p.Args) > 255 {
		return nil, ErrInvalidLength
	}
	argsLen := 0
	for _, a := range p.Args {
		if len(a) > 255 {
			return nil, ErrInvalidLength
		}
		argsLen += len(a)
	}
	out := make([]byte, 9+len(p.Args)+len(p.User)+len(p.Port)+len(p.RemAddr)+argsLen)
	out[0] = uint8(p.Flags)
	out[1] = p.AuthenMethod
	out[2] = p.PrivLevel
	out[3] = uint8(p.AuthenType)
	out[4] = uint8(p.AuthenService)
	out[5] = uint8(len(p.User))
	out[6] = uint8(len(p.Port))
	out[7] = uint8(len(p.RemAddr))
	out[8] = uint8(len(p.Args))
	off := 9
	for _, a := range p.Args {
		out[off] = uint8(len(a))
		off++
	}
	off += copy(out[off:], p.User)
	off += copy(out[off:], p.Port)
	off += copy(out[off:], p.RemAddr)
	for _, a := range p.Args {
		off += copy(out[off:], a)
	}
	return out, nil
}

// ParseAcctRequest parses an RFC 8907 §7.1 Accounting REQUEST body from b.
func ParseAcctRequest(b []byte) (AcctRequest, error) {
	if len(b) < 9 {
		return AcctRequest{}, ErrTruncatedPacket
	}
	userLen := int(b[5])
	portLen := int(b[6])
	remLen := int(b[7])
	argCnt := int(b[8])
	if len(b) < 9+argCnt {
		return AcctRequest{}, ErrTruncatedPacket
	}
	argLens := b[9 : 9+argCnt]
	argsTotal := 0
	for _, n := range argLens {
		argsTotal += int(n)
	}
	want := 9 + argCnt + userLen + portLen + remLen + argsTotal
	if len(b) != want {
		return AcctRequest{}, fmt.Errorf("%w: acct request got %d want %d", ErrInvalidLength, len(b), want)
	}
	off := 9 + argCnt
	user := string(b[off : off+userLen])
	off += userLen
	port := string(b[off : off+portLen])
	off += portLen
	remAddr := string(b[off : off+remLen])
	off += remLen
	var args []string
	if argCnt > 0 {
		args = make([]string, argCnt)
		for i, n := range argLens {
			args[i] = string(b[off : off+int(n)])
			off += int(n)
		}
	}
	return AcctRequest{
		Flags:         AcctFlags(b[0]),
		AuthenMethod:  b[1],
		PrivLevel:     b[2],
		AuthenType:    AuthenType(b[3]),
		AuthenService: AuthenService(b[4]),
		User:          user,
		Port:          port,
		RemAddr:       remAddr,
		Args:          args,
	}, nil
}

// AcctReply is an RFC 8907 §7.2 Accounting REPLY packet body.
type AcctReply struct {
	ServerMsg string
	Data      []byte
	Status    AcctStatus
}

// MarshalBinary serializes p into an RFC 8907 §7.2 Accounting REPLY body.
func (p AcctReply) MarshalBinary() ([]byte, error) {
	if len(p.ServerMsg) > 65535 || len(p.Data) > 65535 {
		return nil, ErrInvalidLength
	}
	out := make([]byte, 5+len(p.ServerMsg)+len(p.Data))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(p.ServerMsg)))
	binary.BigEndian.PutUint16(out[2:4], uint16(len(p.Data)))
	out[4] = uint8(p.Status)
	off := 5
	off += copy(out[off:], p.ServerMsg)
	copy(out[off:], p.Data)
	return out, nil
}

// ParseAcctReply parses an RFC 8907 §7.2 Accounting REPLY body from b.
func ParseAcctReply(b []byte) (AcctReply, error) {
	if len(b) < 5 {
		return AcctReply{}, ErrTruncatedPacket
	}
	msgLen := int(binary.BigEndian.Uint16(b[0:2]))
	dataLen := int(binary.BigEndian.Uint16(b[2:4]))
	want := 5 + msgLen + dataLen
	if len(b) != want {
		return AcctReply{}, fmt.Errorf("%w: acct reply got %d want %d", ErrInvalidLength, len(b), want)
	}
	return AcctReply{
		ServerMsg: string(b[5 : 5+msgLen]),
		Data:      bytes.Clone(b[5+msgLen : want]),
		Status:    AcctStatus(b[4]),
	}, nil
}
