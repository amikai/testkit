package snmptest

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
)

// Version identifies the SNMP protocol version on the wire.
type Version int32

const (
	Version1  Version = 0
	Version2c Version = 1
	Version3  Version = 3
)

// String returns the human-readable protocol version name.
func (v Version) String() string {
	switch v {
	case Version1:
		return "SNMPv1"
	case Version2c:
		return "SNMPv2c"
	case Version3:
		return "SNMPv3"
	default:
		return fmt.Sprintf("Version(%d)", int32(v))
	}
}

// PDUType identifies the ASN.1 context-specific constructed tag of an SNMP PDU.
type PDUType byte

const (
	PDUGetRequest     PDUType = 0xA0
	PDUGetNextRequest PDUType = 0xA1
	PDUGetResponse    PDUType = 0xA2
	PDUSetRequest     PDUType = 0xA3
	PDUTrapV1         PDUType = 0xA4
	PDUGetBulkRequest PDUType = 0xA5
	PDUInformRequest  PDUType = 0xA6
	PDUTrapV2         PDUType = 0xA7
	PDUReport         PDUType = 0xA8
)

// String returns the human-readable PDU type name.
func (p PDUType) String() string {
	switch p {
	case PDUGetRequest:
		return "GetRequest"
	case PDUGetNextRequest:
		return "GetNextRequest"
	case PDUGetResponse:
		return "GetResponse"
	case PDUSetRequest:
		return "SetRequest"
	case PDUTrapV1:
		return "TrapV1"
	case PDUGetBulkRequest:
		return "GetBulkRequest"
	case PDUInformRequest:
		return "InformRequest"
	case PDUTrapV2:
		return "TrapV2"
	case PDUReport:
		return "Report"
	default:
		return fmt.Sprintf("PDUType(0x%02x)", byte(p))
	}
}

// ErrorStatus represents an RFC 3416 SNMP PDU error-status code.
type ErrorStatus int32

const (
	ErrNoError             ErrorStatus = 0
	ErrTooBig              ErrorStatus = 1
	ErrNoSuchName          ErrorStatus = 2
	ErrBadValue            ErrorStatus = 3
	ErrReadOnly            ErrorStatus = 4
	ErrGenErr              ErrorStatus = 5
	ErrNoAccess            ErrorStatus = 6
	ErrWrongType           ErrorStatus = 7
	ErrWrongLength         ErrorStatus = 8
	ErrWrongEncoding       ErrorStatus = 9
	ErrWrongValue          ErrorStatus = 10
	ErrNoCreation          ErrorStatus = 11
	ErrInconsistentValue   ErrorStatus = 12
	ErrResourceUnavailable ErrorStatus = 13
	ErrCommitFailed        ErrorStatus = 14
	ErrUndoFailed          ErrorStatus = 15
	ErrAuthorizationError  ErrorStatus = 16
	ErrNotWritable         ErrorStatus = 17
	ErrInconsistentName    ErrorStatus = 18
)

// String returns the RFC 3416 name of e.
func (e ErrorStatus) String() string {
	switch e {
	case ErrNoError:
		return "noError"
	case ErrTooBig:
		return "tooBig"
	case ErrNoSuchName:
		return "noSuchName"
	case ErrBadValue:
		return "badValue"
	case ErrReadOnly:
		return "readOnly"
	case ErrGenErr:
		return "genErr"
	case ErrNoAccess:
		return "noAccess"
	case ErrWrongType:
		return "wrongType"
	case ErrWrongLength:
		return "wrongLength"
	case ErrWrongEncoding:
		return "wrongEncoding"
	case ErrWrongValue:
		return "wrongValue"
	case ErrNoCreation:
		return "noCreation"
	case ErrInconsistentValue:
		return "inconsistentValue"
	case ErrResourceUnavailable:
		return "resourceUnavailable"
	case ErrCommitFailed:
		return "commitFailed"
	case ErrUndoFailed:
		return "undoFailed"
	case ErrAuthorizationError:
		return "authorizationError"
	case ErrNotWritable:
		return "notWritable"
	case ErrInconsistentName:
		return "inconsistentName"
	default:
		return fmt.Sprintf("ErrorStatus(%d)", int32(e))
	}
}

// SecurityLevel encodes RFC 3412 SNMPv3 message security flags (bit 0 = auth, bit 1 = priv).
type SecurityLevel uint8

const (
	SecNoAuthNoPriv SecurityLevel = 0
	SecAuthNoPriv   SecurityLevel = 1
	SecAuthPriv     SecurityLevel = 3
)

// String returns the RFC 3412 security level name.
func (s SecurityLevel) String() string {
	switch s {
	case SecNoAuthNoPriv:
		return "noAuthNoPriv"
	case SecAuthNoPriv:
		return "authNoPriv"
	case SecAuthPriv:
		return "authPriv"
	default:
		return fmt.Sprintf("SecurityLevel(%d)", uint8(s))
	}
}

const (
	maxUDPPayload = 65507 // over IPv4
	v3MinMaxSize  = 484   // smallest msgMaxSize that RFC 3412 section 6 allows
)

const (
	v3FlagAuth       byte  = 0x01
	v3FlagPriv       byte  = 0x02
	v3FlagReportable byte  = 0x04
	v3SecurityUSM    int32 = 3
	v3DefaultMaxSize int32 = maxUDPPayload
)

// ErrEncryptedPDU is returned by [ParsePacket] when an SNMPv3 message
// carries an encrypted ScopedPDU that requires USM decryption.
var ErrEncryptedPDU = errors.New("snmptest: SNMPv3 PDU is encrypted")

// V1TrapPDU holds the SNMPv1 Trap-PDU header fields (RFC 1157). GenericTrap
// values outside 0..6 are preserved on the wire for negative testing;
// [Trap.TrapOID] maps only standard RFC 3584 GenericTrap values 0..6.
type V1TrapPDU struct {
	Enterprise   OID
	AgentAddr    netip.Addr
	GenericTrap  int32
	SpecificTrap int32
	Timestamp    uint32
}

// Clone returns an independent copy of t.
func (t *V1TrapPDU) Clone() *V1TrapPDU {
	if t == nil {
		return nil
	}
	return &V1TrapPDU{
		Enterprise:   t.Enterprise.Clone(),
		AgentAddr:    t.AgentAddr,
		GenericTrap:  t.GenericTrap,
		SpecificTrap: t.SpecificTrap,
		Timestamp:    t.Timestamp,
	}
}

// V3Header holds SNMPv3 message header, USM security parameters, and scoped PDU context.
type V3Header struct {
	MsgID           int32
	MaxSize         int32
	Flags           byte
	SecurityModel   int32
	EngineID        []byte
	EngineBoots     int32
	EngineTime      int32
	UserName        string
	AuthParams      []byte
	PrivParams      []byte
	ContextEngineID []byte
	ContextName     string
}

// Clone returns an independent copy of h.
func (h *V3Header) Clone() *V3Header {
	if h == nil {
		return nil
	}
	return &V3Header{
		MsgID:           h.MsgID,
		MaxSize:         h.MaxSize,
		Flags:           h.Flags,
		SecurityModel:   h.SecurityModel,
		EngineID:        bytes.Clone(h.EngineID),
		EngineBoots:     h.EngineBoots,
		EngineTime:      h.EngineTime,
		UserName:        h.UserName,
		AuthParams:      bytes.Clone(h.AuthParams),
		PrivParams:      bytes.Clone(h.PrivParams),
		ContextEngineID: bytes.Clone(h.ContextEngineID),
		ContextName:     h.ContextName,
	}
}

// Packet represents a decoded SNMPv1, SNMPv2c, or SNMPv3 message.
type Packet struct {
	Version        Version     // SNMP protocol version on the wire
	Community      string      // SNMPv1 and SNMPv2c only
	PDUType        PDUType     // ASN.1 PDU tag
	RequestID      int32       // request identifier (unused for [PDUTrapV1])
	ErrorStatus    ErrorStatus // error-status (unused for [PDUGetBulkRequest] and [PDUTrapV1])
	ErrorIndex     int32       // 1-based error-index (unused for [PDUGetBulkRequest] and [PDUTrapV1])
	NonRepeaters   int32       // [PDUGetBulkRequest] only
	MaxRepetitions int32       // [PDUGetBulkRequest] only
	VarBinds       []VarBind   // variable bindings
	TrapV1         *V1TrapPDU  // non-nil for [PDUTrapV1] only
	V3             *V3Header   // non-nil for [Version3] only
}

// Clone returns an independent deep copy of p.
func (p Packet) Clone() Packet {
	out := p
	if p.VarBinds != nil {
		out.VarBinds = make([]VarBind, len(p.VarBinds))
		for i, vb := range p.VarBinds {
			out.VarBinds[i] = vb.Clone()
		}
	}
	out.TrapV1 = p.TrapV1.Clone()
	out.V3 = p.V3.Clone()
	return out
}

// MarshalBinary encodes an SNMPv1, SNMPv2c, or plaintext SNMPv3 packet into
// ASN.1 BER. It implements [encoding.BinaryMarshaler].
//
// MarshalBinary is a low-level BER codec: it does not enforce higher-layer
// protocol rules and intentionally permits authNoPriv plaintext ScopedPDUs,
// unauthenticated privacy flags, and invalid Version/PDUType combinations so
// tests can construct negative wire vectors.
func (p Packet) MarshalBinary() ([]byte, error) {
	switch p.Version {
	case Version1, Version2c:
		pduBytes, err := marshalPDU(p)
		if err != nil {
			return nil, err
		}
		body := make([]byte, 0, len(pduBytes)+len(p.Community)+16)
		body = appendBERInt32(body, int32(p.Version))
		body = appendBEROctetString(body, berTagOctetString, []byte(p.Community))
		body = append(body, pduBytes...)
		return appendBERTLV(nil, berTagSequence, body), nil
	case Version3:
		h := p.V3
		if h == nil {
			return nil, errors.New("snmptest: SNMPv3 packet requires non-nil V3 header")
		}
		scopedPDU, err := marshalScopedPDU(h.ContextEngineID, h.ContextName, p)
		if err != nil {
			return nil, err
		}
		raw, _, _, err := marshalV3Envelope(h, scopedPDU)
		return raw, err
	default:
		return nil, fmt.Errorf("snmptest: unsupported SNMP version %d", p.Version)
	}
}

// ParsePacket decodes an ASN.1 BER SNMPv1, SNMPv2c, or plaintext SNMPv3 packet.
//
// ParsePacket is a low-level BER codec: it decodes plaintext ScopedPDUs
// regardless of message flags (returning [ErrEncryptedPDU] when the ASN.1
// msgData is an encrypted OCTET STRING rather than a plaintext ScopedPDU
// SEQUENCE), accepts non-minimal BER integer encodings, and permits invalid
// Version/PDUType combinations so tests can inspect arbitrary wire vectors.
func ParsePacket(b []byte) (Packet, error) {
	r := newBERReader(b)
	seq, _, err := r.readSequence()
	if err != nil {
		return Packet{}, err
	}
	if r.remaining() != 0 {
		return Packet{}, errBERTrailingData
	}

	verInt, err := seq.readInt32()
	if err != nil {
		return Packet{}, fmt.Errorf("snmptest: version: %w", err)
	}
	ver := Version(verInt)

	switch ver {
	case Version1, Version2c:
		comm, _, err := seq.readOctetString()
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: community: %w", err)
		}
		p, err := unmarshalPDU(&seq)
		if err != nil {
			return Packet{}, err
		}
		if seq.remaining() != 0 {
			return Packet{}, errBERTrailingData
		}
		p.Version = ver
		p.Community = string(comm)
		return p, nil
	case Version3:
		parsed, err := parseV3Raw(b)
		if err != nil {
			return Packet{}, err
		}
		if parsed.encrypted {
			return Packet{}, ErrEncryptedPDU
		}
		ctxEngineID, ctxName, p, err := unmarshalScopedPDU(parsed.msgDataTLV, false)
		if err != nil {
			return Packet{}, err
		}
		h := parsed.header
		h.ContextEngineID = ctxEngineID
		h.ContextName = ctxName
		p.Version = Version3
		p.V3 = h
		return p, nil
	default:
		return Packet{}, fmt.Errorf("snmptest: unsupported SNMP version %d", ver)
	}
}

func marshalPDU(p Packet) ([]byte, error) {
	vbBytes, err := marshalVarBinds(p.VarBinds)
	if err != nil {
		return nil, err
	}

	switch p.PDUType {
	case PDUGetRequest, PDUGetNextRequest, PDUGetResponse, PDUSetRequest, PDUInformRequest, PDUTrapV2, PDUReport:
		body := make([]byte, 0, len(vbBytes)+24)
		body = appendBERInt32(body, p.RequestID)
		body = appendBERInt32(body, int32(p.ErrorStatus))
		body = appendBERInt32(body, p.ErrorIndex)
		body = append(body, vbBytes...)
		return appendBERTLV(nil, byte(p.PDUType), body), nil
	case PDUGetBulkRequest:
		body := make([]byte, 0, len(vbBytes)+24)
		body = appendBERInt32(body, p.RequestID)
		body = appendBERInt32(body, p.NonRepeaters)
		body = appendBERInt32(body, p.MaxRepetitions)
		body = append(body, vbBytes...)
		return appendBERTLV(nil, byte(PDUGetBulkRequest), body), nil
	case PDUTrapV1:
		if p.TrapV1 == nil {
			return nil, errors.New("snmptest: TrapV1 PDU requires non-nil TrapV1 header")
		}
		addr := p.TrapV1.AgentAddr.Unmap()
		if !addr.IsValid() || !addr.Is4() {
			return nil, fmt.Errorf("snmptest: TrapV1 AgentAddr must be valid IPv4, got %q", p.TrapV1.AgentAddr)
		}
		a4 := addr.As4()
		body := make([]byte, 0, len(vbBytes)+48)
		body, err = appendBEROID(body, p.TrapV1.Enterprise)
		if err != nil {
			return nil, fmt.Errorf("snmptest: TrapV1 enterprise: %w", err)
		}
		body = appendBERTLV(body, byte(TypeIPAddress), a4[:])
		body = appendBERInt32(body, p.TrapV1.GenericTrap)
		body = appendBERInt32(body, p.TrapV1.SpecificTrap)
		body = appendBERUint32(body, byte(TypeTimeTicks), p.TrapV1.Timestamp)
		body = append(body, vbBytes...)
		return appendBERTLV(nil, byte(PDUTrapV1), body), nil
	default:
		return nil, fmt.Errorf("snmptest: unsupported PDU type 0x%02x", byte(p.PDUType))
	}
}

func unmarshalPDU(r *berReader) (Packet, error) {
	tag, content, _, err := r.readTLV()
	if err != nil {
		return Packet{}, fmt.Errorf("snmptest: PDU: %w", err)
	}
	pr := newBERReader(content)
	pduType := PDUType(tag)
	p := Packet{PDUType: pduType}

	switch pduType {
	case PDUGetRequest, PDUGetNextRequest, PDUGetResponse, PDUSetRequest, PDUInformRequest, PDUTrapV2, PDUReport:
		if p.RequestID, err = pr.readInt32(); err != nil {
			return Packet{}, fmt.Errorf("snmptest: request-id: %w", err)
		}
		errStatus, err := pr.readInt32()
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: error-status: %w", err)
		}
		p.ErrorStatus = ErrorStatus(errStatus)
		if p.ErrorIndex, err = pr.readInt32(); err != nil {
			return Packet{}, fmt.Errorf("snmptest: error-index: %w", err)
		}
		if p.VarBinds, err = unmarshalVarBinds(&pr); err != nil {
			return Packet{}, err
		}
	case PDUGetBulkRequest:
		if p.RequestID, err = pr.readInt32(); err != nil {
			return Packet{}, fmt.Errorf("snmptest: request-id: %w", err)
		}
		if p.NonRepeaters, err = pr.readInt32(); err != nil {
			return Packet{}, fmt.Errorf("snmptest: non-repeaters: %w", err)
		}
		if p.MaxRepetitions, err = pr.readInt32(); err != nil {
			return Packet{}, fmt.Errorf("snmptest: max-repetitions: %w", err)
		}
		if p.VarBinds, err = unmarshalVarBinds(&pr); err != nil {
			return Packet{}, err
		}
	case PDUTrapV1:
		enterprise, err := pr.readOID()
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 enterprise: %w", err)
		}
		ipContent, _, err := pr.readExpectedTLV(byte(TypeIPAddress))
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 agent-addr: %w", err)
		}
		if len(ipContent) != 4 {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 agent-addr must be 4 bytes, got %d", len(ipContent))
		}
		generic, err := pr.readInt32()
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 generic-trap: %w", err)
		}
		specific, err := pr.readInt32()
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 specific-trap: %w", err)
		}
		tsContent, _, err := pr.readExpectedTLV(byte(TypeTimeTicks))
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 time-stamp: %w", err)
		}
		ts, err := decodeBERUint32(tsContent)
		if err != nil {
			return Packet{}, fmt.Errorf("snmptest: TrapV1 time-stamp: %w", err)
		}
		vbs, err := unmarshalVarBinds(&pr)
		if err != nil {
			return Packet{}, err
		}
		p.TrapV1 = &V1TrapPDU{
			Enterprise:   enterprise,
			AgentAddr:    netip.AddrFrom4([4]byte{ipContent[0], ipContent[1], ipContent[2], ipContent[3]}),
			GenericTrap:  generic,
			SpecificTrap: specific,
			Timestamp:    ts,
		}
		p.VarBinds = vbs
	default:
		return Packet{}, fmt.Errorf("snmptest: unsupported PDU tag 0x%02x", tag)
	}

	if pr.remaining() != 0 {
		return Packet{}, errBERTrailingData
	}
	return p, nil
}

func marshalVarBinds(vbs []VarBind) ([]byte, error) {
	body := make([]byte, 0, len(vbs)*16)
	for i, vb := range vbs {
		entry := make([]byte, 0, 16)
		var err error
		entry, err = appendBEROID(entry, vb.OID)
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind[%d] OID: %w", i, err)
		}
		entry, err = appendBERValue(entry, vb.Value)
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind[%d] value: %w", i, err)
		}
		body = appendBERTLV(body, berTagSequence, entry)
	}
	return appendBERTLV(nil, berTagSequence, body), nil
}

func unmarshalVarBinds(r *berReader) ([]VarBind, error) {
	list, _, err := r.readSequence()
	if err != nil {
		return nil, fmt.Errorf("snmptest: varbinds: %w", err)
	}
	var out []VarBind
	for list.remaining() > 0 {
		item, _, err := list.readSequence()
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind entry: %w", err)
		}
		oid, err := item.readOID()
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind OID: %w", err)
		}
		valTag, valContent, _, err := item.readTLV()
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind value: %w", err)
		}
		val, err := decodeBERValue(valTag, valContent)
		if err != nil {
			return nil, fmt.Errorf("snmptest: varbind value: %w", err)
		}
		if item.remaining() != 0 {
			return nil, errBERTrailingData
		}
		out = append(out, VarBind{OID: oid, Value: val})
	}
	return out, nil
}

func marshalScopedPDU(contextEngineID []byte, contextName string, p Packet) ([]byte, error) {
	pduBytes, err := marshalPDU(p)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, len(contextEngineID)+len(contextName)+len(pduBytes)+16)
	body = appendBEROctetString(body, berTagOctetString, contextEngineID)
	body = appendBEROctetString(body, berTagOctetString, []byte(contextName))
	body = append(body, pduBytes...)
	return appendBERTLV(nil, berTagSequence, body), nil
}

func unmarshalScopedPDU(b []byte, allowTrailingPadding bool) (contextEngineID []byte, contextName string, p Packet, err error) {
	r := newBERReader(b)
	seq, _, err := r.readSequence()
	if err != nil {
		return nil, "", Packet{}, fmt.Errorf("snmptest: scopedPDU: %w", err)
	}
	if !allowTrailingPadding && r.remaining() != 0 {
		return nil, "", Packet{}, errBERTrailingData
	}

	ctxEngineID, _, err := seq.readOctetString()
	if err != nil {
		return nil, "", Packet{}, fmt.Errorf("snmptest: contextEngineID: %w", err)
	}
	ctxName, _, err := seq.readOctetString()
	if err != nil {
		return nil, "", Packet{}, fmt.Errorf("snmptest: contextName: %w", err)
	}
	pdu, err := unmarshalPDU(&seq)
	if err != nil {
		return nil, "", Packet{}, err
	}
	if seq.remaining() != 0 {
		return nil, "", Packet{}, errBERTrailingData
	}
	return bytes.Clone(ctxEngineID), string(ctxName), pdu, nil
}

func marshalV3Envelope(h *V3Header, msgDataTLV []byte) (raw []byte, authOffset int, authLen int, err error) {
	maxSize := h.MaxSize
	if maxSize == 0 {
		maxSize = v3DefaultMaxSize
	}
	secModel := h.SecurityModel
	if secModel == 0 {
		secModel = v3SecurityUSM
	}

	globalBody := make([]byte, 0, 24)
	globalBody = appendBERInt32(globalBody, h.MsgID)
	globalBody = appendBERInt32(globalBody, maxSize)
	globalBody = appendBEROctetString(globalBody, berTagOctetString, []byte{h.Flags})
	globalBody = appendBERInt32(globalBody, secModel)
	globalTLV := appendBERTLV(nil, berTagSequence, globalBody)

	usmBody := make([]byte, 0, len(h.EngineID)+len(h.UserName)+len(h.AuthParams)+len(h.PrivParams)+32)
	usmBody = appendBEROctetString(usmBody, berTagOctetString, h.EngineID)
	usmBody = appendBERInt32(usmBody, h.EngineBoots)
	usmBody = appendBERInt32(usmBody, h.EngineTime)
	usmBody = appendBEROctetString(usmBody, berTagOctetString, []byte(h.UserName))
	authRelInUSMBody := len(usmBody) + berHeaderLen(len(h.AuthParams))
	usmBody = appendBEROctetString(usmBody, berTagOctetString, h.AuthParams)
	usmBody = appendBEROctetString(usmBody, berTagOctetString, h.PrivParams)

	usmSeq := appendBERTLV(nil, berTagSequence, usmBody)
	authRelInUSMSeq := berHeaderLen(len(usmBody)) + authRelInUSMBody

	secParamsTLV := appendBEROctetString(nil, berTagOctetString, usmSeq)
	authRelInSecParamsTLV := berHeaderLen(len(usmSeq)) + authRelInUSMSeq

	msgBody := make([]byte, 0, len(globalTLV)+len(secParamsTLV)+len(msgDataTLV)+8)
	msgBody = appendBERInt32(msgBody, int32(Version3))
	msgBody = append(msgBody, globalTLV...)
	secParamsRelInMsgBody := len(msgBody)
	msgBody = append(msgBody, secParamsTLV...)
	msgBody = append(msgBody, msgDataTLV...)

	raw = appendBERTLV(nil, berTagSequence, msgBody)
	authOffset = berHeaderLen(len(msgBody)) + secParamsRelInMsgBody + authRelInSecParamsTLV
	authLen = len(h.AuthParams)
	return raw, authOffset, authLen, nil
}

type parsedV3Raw struct {
	header         *V3Header
	authOffset     int
	authLen        int
	encrypted      bool
	msgDataTLV     []byte
	msgDataContent []byte
}

func parseV3Raw(raw []byte) (parsedV3Raw, error) {
	r := newBERReader(raw)
	seq, seqOffset, err := r.readSequence()
	if err != nil {
		return parsedV3Raw{}, err
	}
	if r.remaining() != 0 {
		return parsedV3Raw{}, errBERTrailingData
	}

	verInt, err := seq.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgVersion: %w", err)
	}
	if Version(verInt) != Version3 {
		return parsedV3Raw{}, fmt.Errorf("snmptest: expected SNMPv3, got version %d", verInt)
	}

	global, _, err := seq.readSequence()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgGlobalData: %w", err)
	}
	msgID, err := global.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgID: %w", err)
	}
	maxSize, err := global.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgMaxSize: %w", err)
	}
	flagsBytes, _, err := global.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgFlags: %w", err)
	}
	if len(flagsBytes) != 1 {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgFlags must be 1 byte, got %d", len(flagsBytes))
	}
	secModel, err := global.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgSecurityModel: %w", err)
	}
	if global.remaining() != 0 {
		return parsedV3Raw{}, errBERTrailingData
	}

	secParamsBytes, secParamsRelOffset, err := seq.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgSecurityParameters: %w", err)
	}
	if secModel != v3SecurityUSM {
		return parsedV3Raw{}, fmt.Errorf("snmptest: unsupported SNMPv3 security model %d", secModel)
	}

	secParamsAbsOffset := seqOffset + secParamsRelOffset
	usmOuter := newBERReader(secParamsBytes)
	usmSeq, usmSeqRelOffset, err := usmOuter.readSequence()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: UsmSecurityParameters: %w", err)
	}
	if usmOuter.remaining() != 0 {
		return parsedV3Raw{}, errBERTrailingData
	}
	usmSeqAbsOffset := secParamsAbsOffset + usmSeqRelOffset

	engineID, _, err := usmSeq.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgAuthoritativeEngineID: %w", err)
	}
	engineBoots, err := usmSeq.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgAuthoritativeEngineBoots: %w", err)
	}
	engineTime, err := usmSeq.readInt32()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgAuthoritativeEngineTime: %w", err)
	}
	userName, _, err := usmSeq.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgUserName: %w", err)
	}
	authParams, authParamsRelOffset, err := usmSeq.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgAuthenticationParameters: %w", err)
	}
	privParams, _, err := usmSeq.readOctetString()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgPrivacyParameters: %w", err)
	}
	if usmSeq.remaining() != 0 {
		return parsedV3Raw{}, errBERTrailingData
	}

	msgDataStart := seq.pos
	msgDataTag, msgDataContent, _, err := seq.readTLV()
	if err != nil {
		return parsedV3Raw{}, fmt.Errorf("snmptest: msgData: %w", err)
	}
	msgDataTLV := seq.buf[msgDataStart:seq.pos]
	if seq.remaining() != 0 {
		return parsedV3Raw{}, errBERTrailingData
	}

	var encrypted bool
	switch msgDataTag {
	case berTagSequence:
		encrypted = false
	case berTagOctetString:
		encrypted = true
	default:
		return parsedV3Raw{}, fmt.Errorf("snmptest: unexpected msgData tag 0x%02x", msgDataTag)
	}

	return parsedV3Raw{
		header: &V3Header{
			MsgID:         msgID,
			MaxSize:       maxSize,
			Flags:         flagsBytes[0],
			SecurityModel: secModel,
			EngineID:      bytes.Clone(engineID),
			EngineBoots:   engineBoots,
			EngineTime:    engineTime,
			UserName:      string(userName),
			AuthParams:    bytes.Clone(authParams),
			PrivParams:    bytes.Clone(privParams),
		},
		authOffset:     usmSeqAbsOffset + authParamsRelOffset,
		authLen:        len(authParams),
		encrypted:      encrypted,
		msgDataTLV:     msgDataTLV,
		msgDataContent: msgDataContent,
	}, nil
}
