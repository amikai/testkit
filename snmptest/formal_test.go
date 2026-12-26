package snmptest

import (
	"bytes"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type formalUSMOutcome uint8

const (
	outcomeOK formalUSMOutcome = iota
	outcomeMalformedDrop
	outcomeUnknownEngineID
	outcomeUnknownUser
	outcomeUnsupportedSecLevel
	outcomeWrongDigest
	outcomeNotInTimeWindow
	outcomeDecryptionError
	formalUSMOutcomeCount
)

func (o formalUSMOutcome) String() string {
	switch o {
	case outcomeOK:
		return "outcomeOK"
	case outcomeMalformedDrop:
		return "outcomeMalformedDrop"
	case outcomeUnknownEngineID:
		return "outcomeUnknownEngineID"
	case outcomeUnknownUser:
		return "outcomeUnknownUser"
	case outcomeUnsupportedSecLevel:
		return "outcomeUnsupportedSecLevel"
	case outcomeWrongDigest:
		return "outcomeWrongDigest"
	case outcomeNotInTimeWindow:
		return "outcomeNotInTimeWindow"
	case outcomeDecryptionError:
		return "outcomeDecryptionError"
	default:
		return fmt.Sprintf("formalUSMOutcome(%d)", uint8(o))
	}
}

type formalEngineCase uint8

const (
	emptyDiscovery formalEngineCase = iota
	wrongEngine
	matchingEngine
)

func (c formalEngineCase) String() string {
	switch c {
	case emptyDiscovery:
		return "emptyDiscovery"
	case wrongEngine:
		return "wrongEngine"
	case matchingEngine:
		return "matchingEngine"
	default:
		return fmt.Sprintf("formalEngineCase(%d)", uint8(c))
	}
}

type formalUserKind uint8

const (
	noAuthNoPriv formalUserKind = iota
	authNoPriv
	authPrivAES
	authPrivDES
)

func (k formalUserKind) String() string {
	switch k {
	case noAuthNoPriv:
		return "noAuthNoPriv"
	case authNoPriv:
		return "authNoPriv"
	case authPrivAES:
		return "authPrivAES"
	case authPrivDES:
		return "authPrivDES"
	default:
		return fmt.Sprintf("formalUserKind(%d)", uint8(k))
	}
}

type formalMACCase uint8

const (
	validMAC formalMACCase = iota
	wrongMAC
)

func (c formalMACCase) String() string {
	if c == validMAC {
		return "validMAC"
	}
	return "wrongMAC"
}

type formalBootsCase uint8

const (
	matchBoots formalBootsCase = iota
	mismatchBoots
	latchedMaxBoots
)

func (c formalBootsCase) String() string {
	switch c {
	case matchBoots:
		return "matchBoots"
	case mismatchBoots:
		return "mismatchBoots"
	case latchedMaxBoots:
		return "latchedMaxBoots"
	default:
		return fmt.Sprintf("formalBootsCase(%d)", uint8(c))
	}
}

type formalPayloadCase uint8

const (
	validPlaintextScopedPDU formalPayloadCase = iota
	validEncryptedScopedPDU
	badPrivSalt
	corruptScopedPDU
)

func (c formalPayloadCase) String() string {
	switch c {
	case validPlaintextScopedPDU:
		return "validPlaintextScopedPDU"
	case validEncryptedScopedPDU:
		return "validEncryptedScopedPDU"
	case badPrivSalt:
		return "badPrivSalt"
	case corruptScopedPDU:
		return "corruptScopedPDU"
	default:
		return fmt.Sprintf("formalPayloadCase(%d)", uint8(c))
	}
}

type formalUSMInput struct {
	engineCase  formalEngineCase
	hasUser     bool
	userKind    formalUserKind
	pktFlags    byte
	macCase     formalMACCase
	bootsCase   formalBootsCase
	timeDelta   int32
	payloadCase formalPayloadCase
}

func (in formalUSMInput) String() string {
	return fmt.Sprintf(
		"engine=%s hasUser=%t user=%s flags=0x%02x mac=%s boots=%s dt=%+d payload=%s",
		in.engineCase, in.hasUser, in.userKind, in.pktFlags, in.macCase, in.bootsCase, in.timeDelta, in.payloadCase,
	)
}

type formalUSMExpectation struct {
	outcome     formalUSMOutcome
	isReport    bool
	reportOID   OID
	reportFlags byte
	authReport  bool
	isDiscovery bool
	isEngineErr bool
	isTimeSync  bool
	counters    [6]uint32
}

func formalReportExpectation(outcome formalUSMOutcome, statIdx int, statOID OID, authReport, isDiscovery, isEngineErr, isTimeSync bool) formalUSMExpectation {
	var counters [6]uint32
	counters[statIdx] = 1
	var flags byte
	if authReport {
		flags = v3FlagAuth
	}
	return formalUSMExpectation{
		outcome:     outcome,
		isReport:    true,
		reportOID:   statOID,
		reportFlags: flags,
		authReport:  authReport,
		isDiscovery: isDiscovery,
		isEngineErr: isEngineErr,
		isTimeSync:  isTimeSync,
		counters:    counters,
	}
}

func expectedRFC3414Outcome(in formalUSMInput) formalUSMExpectation {
	if in.engineCase != matchingEngine {
		return formalReportExpectation(
			outcomeUnknownEngineID,
			3,
			oidUsmStatsUnknownEngineIDs,
			false,
			in.engineCase == emptyDiscovery,
			true,
			false,
		)
	}

	if !in.hasUser {
		return formalReportExpectation(
			outcomeUnknownUser,
			2,
			oidUsmStatsUnknownUserNames,
			false,
			false,
			false,
			false,
		)
	}

	reqAuth := in.pktFlags&v3FlagAuth != 0
	reqPriv := in.pktFlags&v3FlagPriv != 0
	userSupportsAuth := in.userKind != noAuthNoPriv
	userSupportsPriv := in.userKind == authPrivAES || in.userKind == authPrivDES

	invalidFlagCombo := reqPriv && !reqAuth
	exceedsUserProto := (reqAuth && !userSupportsAuth) || (reqPriv && !userSupportsPriv)
	belowMinAuth := !reqAuth && userSupportsAuth
	if invalidFlagCombo || exceedsUserProto || belowMinAuth {
		return formalReportExpectation(
			outcomeUnsupportedSecLevel,
			0,
			oidUsmStatsUnsupportedSecLevels,
			false,
			false,
			false,
			false,
		)
	}

	if reqAuth {
		if in.macCase != validMAC {
			return formalReportExpectation(
				outcomeWrongDigest,
				4,
				oidUsmStatsWrongDigests,
				false,
				false,
				false,
				false,
			)
		}

		withinWindow := in.bootsCase == matchBoots && in.timeDelta >= -150 && in.timeDelta <= 150
		if !withinWindow {
			return formalReportExpectation(
				outcomeNotInTimeWindow,
				1,
				oidUsmStatsNotInTimeWindows,
				true,
				false,
				false,
				true,
			)
		}
	}

	if userSupportsPriv && !reqPriv {
		return formalReportExpectation(
			outcomeUnsupportedSecLevel,
			0,
			oidUsmStatsUnsupportedSecLevels,
			false,
			false,
			false,
			false,
		)
	}

	if reqPriv {
		if in.payloadCase == validEncryptedScopedPDU {
			return formalUSMExpectation{outcome: outcomeOK}
		}
		return formalReportExpectation(
			outcomeDecryptionError,
			5,
			oidUsmStatsDecryptionErrors,
			false,
			false,
			false,
			false,
		)
	}

	switch in.payloadCase {
	case validPlaintextScopedPDU:
		return formalUSMExpectation{outcome: outcomeOK}
	case corruptScopedPDU:
		return formalUSMExpectation{outcome: outcomeMalformedDrop}
	default:
		return formalReportExpectation(
			outcomeDecryptionError,
			5,
			oidUsmStatsDecryptionErrors,
			false,
			false,
			false,
			false,
		)
	}
}

func classifyFormalUSMResult(t *testing.T, in formalUSMInput, res authoritativeV3Result) formalUSMOutcome {
	t.Helper()
	if res.ok {
		if res.malformed {
			t.Fatalf("%s: result marked both ok and malformed", in)
		}
		return outcomeOK
	}
	if res.malformed {
		return outcomeMalformedDrop
	}
	if res.report.PDUType != PDUReport || len(res.report.VarBinds) != 1 {
		t.Fatalf("%s: non-ok non-malformed result missing 1-varbind Report PDU: %+v", in, res.report)
	}
	oid := res.report.VarBinds[0].OID
	switch {
	case oid.Equal(oidUsmStatsUnsupportedSecLevels):
		return outcomeUnsupportedSecLevel
	case oid.Equal(oidUsmStatsNotInTimeWindows):
		return outcomeNotInTimeWindow
	case oid.Equal(oidUsmStatsUnknownUserNames):
		return outcomeUnknownUser
	case oid.Equal(oidUsmStatsUnknownEngineIDs):
		return outcomeUnknownEngineID
	case oid.Equal(oidUsmStatsWrongDigests):
		return outcomeWrongDigest
	case oid.Equal(oidUsmStatsDecryptionErrors):
		return outcomeDecryptionError
	default:
		t.Fatalf("%s: unexpected Report varbind OID %s", in, oid)
		return outcomeOK
	}
}

func snapshotUSMCounters(s *usmStats) [6]uint32 {
	return [6]uint32{
		s.unsupportedSecLevels.Load(),
		s.notInTimeWindows.Load(),
		s.unknownUserNames.Load(),
		s.unknownEngineIDs.Load(),
		s.wrongDigests.Load(),
		s.decryptionErrors.Load(),
	}
}

func assertFormalUSMDecision(
	t *testing.T,
	in formalUSMInput,
	reqEngineID []byte,
	agentEngineID []byte,
	agentBoots int32,
	engTime int32,
	reqID int32,
	user V3User,
	res authoritativeV3Result,
	stats *usmStats,
) formalUSMOutcome {
	t.Helper()
	gotOutcome := classifyFormalUSMResult(t, in, res)
	want := expectedRFC3414Outcome(in)
	if gotOutcome != want.outcome {
		t.Fatalf("%s: outcome = %s, want %s (err=%v)", in, gotOutcome, want.outcome, res.err)
	}

	gotCounters := snapshotUSMCounters(stats)
	if gotCounters != want.counters {
		t.Fatalf("%s: counters = %v, want %v", in, gotCounters, want.counters)
	}

	var counterSum uint32
	for _, c := range gotCounters {
		counterSum += c
	}
	wantSum := uint32(0)
	if want.isReport {
		wantSum = 1
	}
	if counterSum != wantSum {
		t.Fatalf("%s: counter conservation violated: sum=%d, want %d", in, counterSum, wantSum)
	}

	wantDiscovery := len(reqEngineID) == 0 && want.outcome == outcomeUnknownEngineID
	if res.isDiscovery != wantDiscovery || res.isDiscovery != want.isDiscovery {
		t.Fatalf("%s: isDiscovery = %t, want %t", in, res.isDiscovery, wantDiscovery)
	}
	if res.isEngineErr != want.isEngineErr {
		t.Fatalf("%s: isEngineErr = %t, want %t", in, res.isEngineErr, want.isEngineErr)
	}
	if res.isTimeSync != want.isTimeSync {
		t.Fatalf("%s: isTimeSync = %t, want %t", in, res.isTimeSync, want.isTimeSync)
	}

	switch {
	case want.outcome == outcomeOK:
		if !res.ok || res.malformed || res.err != nil || res.reportUser != nil {
			t.Fatalf("%s: unexpected ok result fields: %+v", in, res)
		}
		if res.packet.PDUType != PDUGetRequest || res.packet.RequestID != reqID || res.user.Name != user.Name {
			t.Fatalf("%s: unexpected decoded packet/user: pkt=%+v user=%+v", in, res.packet, res.user)
		}
	case want.outcome == outcomeMalformedDrop:
		if res.ok || !res.malformed || res.err == nil || res.reportUser != nil {
			t.Fatalf("%s: unexpected malformed drop fields: %+v", in, res)
		}
	case want.isReport:
		if res.ok || res.malformed || res.err == nil {
			t.Fatalf("%s: expected error report result, got %+v", in, res)
		}
		if res.report.Version != Version3 || res.report.PDUType != PDUReport || res.report.V3 == nil {
			t.Fatalf("%s: malformed report envelope: %+v", in, res.report)
		}
		if len(res.report.VarBinds) != 1 || !res.report.VarBinds[0].OID.Equal(want.reportOID) || !res.report.VarBinds[0].Value.Equal(Counter32(1)) {
			t.Fatalf("%s: report varbinds = %+v, want OID %s = 1", in, res.report.VarBinds, want.reportOID)
		}
		if res.report.V3.Flags != want.reportFlags {
			t.Fatalf("%s: report.V3.Flags = 0x%02x, want 0x%02x", in, res.report.V3.Flags, want.reportFlags)
		}
		if !bytes.Equal(res.report.V3.EngineID, agentEngineID) || res.report.V3.EngineBoots != agentBoots || res.report.V3.EngineTime != engTime {
			t.Fatalf("%s: report engine params = (%x, %d, %d), want (%x, %d, %d)",
				in, res.report.V3.EngineID, res.report.V3.EngineBoots, res.report.V3.EngineTime,
				agentEngineID, agentBoots, engTime)
		}
		if want.authReport {
			if res.reportUser == nil || res.reportUser.Name != user.Name {
				t.Fatalf("%s: expected authenticated reportUser %q, got %+v", in, user.Name, res.reportUser)
			}
		} else if res.reportUser != nil {
			t.Fatalf("%s: expected nil reportUser, got %+v", in, res.reportUser)
		}
	}
	return gotOutcome
}

func TestFormalUSMAuthoritativeDecisionTable(t *testing.T) {
	t.Parallel()
	const (
		formalAuthPass = "formal-usm-auth-secret"
		formalPrivPass = "formal-usm-priv-secret"
		formalEngTime  = int32(1000)
		formalReqID    = int32(777)
		formalMsgID    = int32(42)
	)

	proc := newUSMProcessor()
	agentEngineID := bytes.Clone(defaultAgentEngineID)

	authKul, err := proc.localizedKey(AuthSHA256, formalAuthPass, agentEngineID)
	if err != nil {
		t.Fatalf("localizedKey(auth): %v", err)
	}
	privKul, err := proc.localizedKey(AuthSHA256, formalPrivPass, agentEngineID)
	if err != nil {
		t.Fatalf("localizedKey(priv): %v", err)
	}

	validScopedTLV, err := marshalScopedPDU(agentEngineID, "ctx", Packet{
		Version:   Version3,
		PDUType:   PDUGetRequest,
		RequestID: formalReqID,
		VarBinds:  []VarBind{{OID: OID{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value: Null()}},
	})
	if err != nil {
		t.Fatalf("marshalScopedPDU: %v", err)
	}
	corruptScopedTLV := []byte{berTagSequence, 0x02, 0xff, 0x00}
	validSalt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	shortSalt := []byte{1, 2, 3, 4}

	users := map[formalUserKind]V3User{
		noAuthNoPriv: {Name: "formal-noauth"},
		authNoPriv: {
			Name:         "formal-auth",
			AuthProtocol: AuthSHA256,
			AuthPass:     formalAuthPass,
		},
		authPrivAES: {
			Name:         "formal-aes",
			AuthProtocol: AuthSHA256,
			AuthPass:     formalAuthPass,
			PrivProtocol: PrivAES128,
			PrivPass:     formalPrivPass,
		},
		authPrivDES: {
			Name:         "formal-des",
			AuthProtocol: AuthSHA256,
			AuthPass:     formalAuthPass,
			PrivProtocol: PrivDES,
			PrivPass:     formalPrivPass,
		},
	}

	engineIDs := map[formalEngineCase][]byte{
		emptyDiscovery: nil,
		wrongEngine:    []byte("wrong-eng"),
		matchingEngine: agentEngineID,
	}

	engineCases := []formalEngineCase{emptyDiscovery, wrongEngine, matchingEngine}
	hasUsers := []bool{false, true}
	userKinds := []formalUserKind{noAuthNoPriv, authNoPriv, authPrivAES, authPrivDES}
	pktFlagCases := []byte{0, v3FlagAuth, v3FlagPriv, v3FlagAuth | v3FlagPriv}
	macCases := []formalMACCase{validMAC, wrongMAC}
	bootsCases := []formalBootsCase{matchBoots, mismatchBoots, latchedMaxBoots}
	timeDeltas := []int32{-151, -150, 0, 150, 151}
	payloadCases := []formalPayloadCase{validPlaintextScopedPDU, validEncryptedScopedPDU, badPrivSalt, corruptScopedPDU}

	digestLen := authDigestLen(AuthSHA256)
	var totalCombinations int
	var outcomeCounts [formalUSMOutcomeCount]int

	for _, uk := range userKinds {
		user := users[uk]
		for _, bc := range bootsCases {
			agentBoots := int32(7)
			pktBoots := int32(7)
			switch bc {
			case mismatchBoots:
				pktBoots = 6
			case latchedMaxBoots:
				agentBoots = math.MaxInt32
				pktBoots = math.MaxInt32
			}

			for _, dt := range timeDeltas {
				pktTime := formalEngTime + dt

				encryptForUser := func(plain []byte) []byte {
					if user.PrivProtocol == PrivDES {
						ct, cerr := encryptDES(privKul, validSalt, plain)
						if cerr != nil {
							t.Fatalf("encryptDES: %v", cerr)
						}
						return appendBEROctetString(nil, berTagOctetString, ct)
					}
					ct, cerr := encryptAES128(privKul, pktBoots, pktTime, validSalt, plain)
					if cerr != nil {
						t.Fatalf("encryptAES128: %v", cerr)
					}
					return appendBEROctetString(nil, berTagOctetString, ct)
				}

				encValidTLV := encryptForUser(validScopedTLV)
				encCorruptTLV := encryptForUser(corruptScopedTLV)

				for _, pc := range payloadCases {
					for _, pf := range pktFlagCases {
						var msgDataTLV []byte
						var privParams []byte
						switch pc {
						case validPlaintextScopedPDU:
							msgDataTLV = validScopedTLV
							if pf&v3FlagPriv != 0 {
								privParams = validSalt
							}
						case validEncryptedScopedPDU:
							msgDataTLV = encValidTLV
							privParams = validSalt
						case badPrivSalt:
							msgDataTLV = encValidTLV
							privParams = shortSalt
						case corruptScopedPDU:
							if pf&v3FlagPriv != 0 {
								msgDataTLV = encCorruptTLV
								privParams = validSalt
							} else {
								msgDataTLV = corruptScopedTLV
							}
						}

						for _, ec := range engineCases {
							reqEngineID := engineIDs[ec]
							for _, mc := range macCases {
								var authParams []byte
								if pf&v3FlagAuth != 0 {
									authParams = make([]byte, digestLen)
								} else if mc == wrongMAC {
									authParams = []byte{0xde, 0xad}
								}

								hdr := &V3Header{
									MsgID:         formalMsgID,
									MaxSize:       v3DefaultMaxSize,
									Flags:         pf,
									SecurityModel: v3SecurityUSM,
									EngineID:      reqEngineID,
									EngineBoots:   pktBoots,
									EngineTime:    pktTime,
									UserName:      user.Name,
									AuthParams:    authParams,
									PrivParams:    privParams,
								}
								raw, authOff, authLen, merr := marshalV3Envelope(hdr, msgDataTLV)
								if merr != nil {
									t.Fatalf("marshalV3Envelope: %v", merr)
								}
								if pf&v3FlagAuth != 0 {
									mac, cerr := computeUSMMAC(AuthSHA256, authKul, raw, authOff, authLen)
									if cerr != nil {
										t.Fatalf("computeUSMMAC: %v", cerr)
									}
									if mc == wrongMAC {
										mac[0] ^= 0xff
									}
									copy(raw[authOff:authOff+authLen], mac)
								}

								baseParsed, perr := parseV3Raw(raw)
								if perr != nil {
									t.Fatalf("parseV3Raw: %v", perr)
								}

								for _, hu := range hasUsers {
									totalCombinations++
									in := formalUSMInput{
										engineCase:  ec,
										hasUser:     hu,
										userKind:    uk,
										pktFlags:    pf,
										macCase:     mc,
										bootsCase:   bc,
										timeDelta:   dt,
										payloadCase: pc,
									}

									parsed := baseParsed
									parsed.header = baseParsed.header.Clone()

									var stats usmStats
									res := proc.verifyAuthoritativeV3(raw, parsed, usmEngine{id: agentEngineID, boots: agentBoots, time: formalEngTime}, userIf(user, hu), &stats)
									gotOutcome := assertFormalUSMDecision(t, in, reqEngineID, agentEngineID, agentBoots, formalEngTime, formalReqID, user, res, &stats)
									outcomeCounts[gotOutcome]++
								}
							}
						}
					}
				}
			}
		}
	}

	if totalCombinations != 11520 {
		t.Fatalf("explored %d combinations, want 11520", totalCombinations)
	}
	for o := formalUSMOutcome(0); o < formalUSMOutcomeCount; o++ {
		if outcomeCounts[o] == 0 {
			t.Fatalf("outcome %s was never exercised across 11520 combinations", o)
		}
	}
}

type formalOIDValue struct {
	oid OID
	val Value
}

func formalSetLookup(subset []formalOIDValue, q OID) (Value, bool) {
	for _, item := range subset {
		if item.oid.Equal(q) {
			return item.val, true
		}
	}
	return Value{}, false
}

func formalSetHasSibling(subset []formalOIDValue, q OID) bool {
	if len(q) < 2 {
		return false
	}
	prefix := q[:len(q)-1]
	for _, item := range subset {
		if len(item.oid) == len(q) && slices.Equal(item.oid[:len(q)-1], prefix) {
			return true
		}
	}
	return false
}

func formalSetHasDirectChild(subset []formalOIDValue, q OID) bool {
	for _, item := range subset {
		if len(item.oid) == len(q)+1 && slices.Equal(item.oid[:len(q)], q) {
			return true
		}
	}
	return false
}

func formalSetHasProperAncestor(subset []formalOIDValue, q OID) bool {
	for _, item := range subset {
		if len(item.oid) < len(q) && slices.Equal(q[:len(item.oid)], item.oid) {
			return true
		}
	}
	return false
}

func formalSetMinSuccessor(subset []formalOIDValue, q OID) (OID, Value, bool) {
	var bestOID OID
	var bestVal Value
	found := false
	for _, item := range subset {
		if item.oid.Compare(q) > 0 {
			if !found || item.oid.Compare(bestOID) < 0 {
				bestOID = item.oid
				bestVal = item.val
				found = true
			}
		}
	}
	return bestOID, bestVal, found
}

func TestFormalMIBTreeGetAndGetNextExhaustive(t *testing.T) {
	t.Parallel()
	universe := []OID{
		MustParseOID("1.3"),
		MustParseOID("1.3.6.1"),
		MustParseOID("1.3.6.1.3.1.0"),
		MustParseOID("1.3.6.1.3.2.0"),
		MustParseOID("1.3.6.1.4.1.1.1"),
		MustParseOID("1.3.6.1.4.1.1.1.1"),
		MustParseOID("1.3.6.1.4.1.1.1.1.9"),
		MustParseOID("1.3.6.1.4.1.1.1.2"),
		MustParseOID("1.3.6.1.4.1.1.2"),
		MustParseOID("1.3.6.1.4.1.1.2.1"),
		MustParseOID("1.4.1.0"),
	}
	if len(universe) != 11 {
		t.Fatalf("len(universe) = %d, want 11", len(universe))
	}

	queries := make([]OID, 0, 15)
	queries = append(queries, universe...)
	queries = append(queries,
		MustParseOID("1.2.0"),
		MustParseOID("1.3.6.1.3.9.0"),
		MustParseOID("1.3.6.1.4.1.1.1.3"),
		MustParseOID("1.9.0"),
	)
	if len(queries) != 15 {
		t.Fatalf("len(queries) = %d, want 15", len(queries))
	}

	universeVals := make([]Value, len(universe))
	for i := range universe {
		universeVals[i] = Integer(int32(100 + i))
	}

	const totalMasks = 1 << 11
	var (
		totalPairs      int
		seenExact       int
		seenSiblingOnly int
		seenChildOnly   int
		seenAncOnly     int
		seenNoSuchObj   int
		seenNextHit     int
		seenEndOfView   int
	)

	var subsetBuf [11]formalOIDValue
	var req [1]VarBind

	for mask := 0; mask < totalMasks; mask++ {
		var store mibStore
		subset := subsetBuf[:0]
		for step := 0; step < len(universe); step++ {
			idx := (step*7 + 3) % len(universe)
			if mask&(1<<idx) != 0 {
				store.set(universe[idx], universeVals[idx], false)
				subset = append(subset, formalOIDValue{oid: universe[idx], val: universeVals[idx]})
			}
		}

		for i := 1; i < len(store.entries); i++ {
			if store.entries[i-1].oid.Compare(store.entries[i].oid) >= 0 {
				t.Fatalf("mask=0x%03x: mibStore entries not strictly sorted at %d: %s >= %s",
					mask, i, store.entries[i-1].oid, store.entries[i].oid)
			}
		}

		for _, q := range queries {
			totalPairs++
			req[0] = VarBind{OID: q, Value: Null()}

			exactVal, inSet := formalSetLookup(subset, q)
			hasSib := !inSet && formalSetHasSibling(subset, q)
			hasChild := !inSet && formalSetHasDirectChild(subset, q)
			hasAnc := !inSet && formalSetHasProperAncestor(subset, q)
			wantNoSuchInst := hasSib || hasChild || hasAnc

			switch {
			case inSet:
				seenExact++
			case hasSib && !hasChild && !hasAnc:
				seenSiblingOnly++
			case !hasSib && hasChild && !hasAnc:
				seenChildOnly++
			case !hasSib && !hasChild && hasAnc:
				seenAncOnly++
			case !wantNoSuchInst:
				seenNoSuchObj++
			}

			v1GetVBs, v1GetErr, v1GetIdx, _ := evalGet(store.entries, Version1, req[:])
			if inSet {
				if v1GetErr != ErrNoError || v1GetIdx != 0 || len(v1GetVBs) != 1 || !v1GetVBs[0].OID.Equal(q) || !v1GetVBs[0].Value.Equal(exactVal) {
					t.Fatalf("mask=0x%03x q=%s v1 evalGet = (%+v, %v, %d), want (%s=%v, noError, 0)",
						mask, q, v1GetVBs, v1GetErr, v1GetIdx, q, exactVal)
				}
			} else {
				if v1GetErr != ErrNoSuchName || v1GetIdx != 1 || len(v1GetVBs) != 1 || !v1GetVBs[0].OID.Equal(q) || !v1GetVBs[0].Value.Equal(Null()) {
					t.Fatalf("mask=0x%03x q=%s v1 evalGet = (%+v, %v, %d), want (Null, noSuchName, 1)",
						mask, q, v1GetVBs, v1GetErr, v1GetIdx)
				}
			}

			v2GetVBs, v2GetErr, v2GetIdx, _ := evalGet(store.entries, Version2c, req[:])
			wantV2GetVal := NoSuchObject()
			if inSet {
				wantV2GetVal = exactVal
			} else if wantNoSuchInst {
				wantV2GetVal = NoSuchInstance()
			}
			if v2GetErr != ErrNoError || v2GetIdx != 0 || len(v2GetVBs) != 1 || !v2GetVBs[0].OID.Equal(q) || !v2GetVBs[0].Value.Equal(wantV2GetVal) {
				t.Fatalf("mask=0x%03x q=%s v2c evalGet = (%+v, %v, %d), want (%s=%v, noError, 0)",
					mask, q, v2GetVBs, v2GetErr, v2GetIdx, q, wantV2GetVal)
			}

			succOID, succVal, hasSucc := formalSetMinSuccessor(subset, q)
			if hasSucc {
				seenNextHit++
			} else {
				seenEndOfView++
			}

			v1NextVBs, v1NextErr, v1NextIdx, _ := evalGetNext(store.entries, Version1, req[:])
			if hasSucc {
				if v1NextErr != ErrNoError || v1NextIdx != 0 || len(v1NextVBs) != 1 || !v1NextVBs[0].OID.Equal(succOID) || !v1NextVBs[0].Value.Equal(succVal) {
					t.Fatalf("mask=0x%03x q=%s v1 evalGetNext = (%+v, %v, %d), want (%s=%v, noError, 0)",
						mask, q, v1NextVBs, v1NextErr, v1NextIdx, succOID, succVal)
				}
			} else {
				if v1NextErr != ErrNoSuchName || v1NextIdx != 1 || len(v1NextVBs) != 1 || !v1NextVBs[0].OID.Equal(q) || !v1NextVBs[0].Value.Equal(Null()) {
					t.Fatalf("mask=0x%03x q=%s v1 evalGetNext = (%+v, %v, %d), want (Null, noSuchName, 1)",
						mask, q, v1NextVBs, v1NextErr, v1NextIdx)
				}
			}

			v2NextVBs, v2NextErr, v2NextIdx, _ := evalGetNext(store.entries, Version2c, req[:])
			wantNextOID := q
			wantNextVal := EndOfMibView()
			if hasSucc {
				wantNextOID = succOID
				wantNextVal = succVal
			}
			if v2NextErr != ErrNoError || v2NextIdx != 0 || len(v2NextVBs) != 1 || !v2NextVBs[0].OID.Equal(wantNextOID) || !v2NextVBs[0].Value.Equal(wantNextVal) {
				t.Fatalf("mask=0x%03x q=%s v2c evalGetNext = (%+v, %v, %d), want (%s=%v, noError, 0)",
					mask, q, v2NextVBs, v2NextErr, v2NextIdx, wantNextOID, wantNextVal)
			}
		}
	}

	if totalPairs != 30720 {
		t.Fatalf("explored %d (tree, query) pairs, want 30720", totalPairs)
	}
	if seenExact == 0 || seenSiblingOnly == 0 || seenChildOnly == 0 || seenAncOnly == 0 || seenNoSuchObj == 0 || seenNextHit == 0 || seenEndOfView == 0 {
		t.Fatalf("vacuous MIB tree coverage: exact=%d sib=%d child=%d anc=%d nso=%d next=%d eom=%d",
			seenExact, seenSiblingOnly, seenChildOnly, seenAncOnly, seenNoSuchObj, seenNextHit, seenEndOfView)
	}
}

type formalSlotKind uint8

const (
	slotAbsent formalSlotKind = iota
	slotWritableInt0
	slotWritableInt1
	slotWritableOctetX
	slotReadOnlyInt0
	slotFuncVal
	slotWritableOctetY
	formalSlotKindCount
)

func (s formalSlotKind) String() string {
	switch s {
	case slotAbsent:
		return "absent"
	case slotWritableInt0:
		return "writableInt(0)"
	case slotWritableInt1:
		return "writableInt(1)"
	case slotWritableOctetX:
		return "writableOctet(x)"
	case slotReadOnlyInt0:
		return "readOnlyInt(0)"
	case slotFuncVal:
		return "funcVal"
	case slotWritableOctetY:
		return "writableOctet(y)"
	default:
		return fmt.Sprintf("formalSlotKind(%d)", uint8(s))
	}
}

func (s formalSlotKind) isWritable() bool {
	return s != slotReadOnlyInt0 && s != slotFuncVal
}

type formalMIBPairState struct {
	a formalSlotKind
	b formalSlotKind
}

func (st formalMIBPairState) String() string {
	return fmt.Sprintf("(oidA=%s, oidB=%s)", st.a, st.b)
}

func applyFormalSlot(store *mibStore, oid OID, slot formalSlotKind, fn func() Value) {
	switch slot {
	case slotAbsent:
	case slotWritableInt0:
		store.set(oid, Integer(0), false)
	case slotWritableInt1:
		store.set(oid, Integer(1), false)
	case slotWritableOctetX:
		store.set(oid, OctetString("x"), false)
	case slotWritableOctetY:
		store.set(oid, OctetString("y"), false)
	case slotReadOnlyInt0:
		store.set(oid, Integer(0), true)
	case slotFuncVal:
		store.setFunc(oid, fn)
	}
}

func buildFormalMIBStore(st formalMIBPairState, oidA, oidB OID, fn func() Value) mibStore {
	var s mibStore
	applyFormalSlot(&s, oidA, st.a, fn)
	applyFormalSlot(&s, oidB, st.b, fn)
	return s
}

func deepCloneMIBEntries(entries []mibEntry) []mibEntry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]mibEntry, len(entries))
	for i, e := range entries {
		out[i] = mibEntry{
			oid:      e.oid.Clone(),
			value:    e.value.Clone(),
			readOnly: e.readOnly,
			fn:       e.fn,
		}
	}
	return out
}

func formalMIBEntriesEqual(a, b []mibEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].oid.Equal(b[i].oid) {
			return false
		}
		if a[i].readOnly != b[i].readOnly {
			return false
		}
		if (a[i].fn != nil) != (b[i].fn != nil) {
			return false
		}
		if !a[i].value.Equal(b[i].value) {
			return false
		}
		if !a[i].eval().Equal(b[i].eval()) {
			return false
		}
	}
	return true
}

func slotFromWrittenValue(t *testing.T, v Value) formalSlotKind {
	t.Helper()
	if v.Equal(Integer(1)) {
		return slotWritableInt1
	}
	if v.Equal(OctetString("y")) {
		return slotWritableOctetY
	}
	t.Fatalf("unexpected committed SET value %v", v)
	return slotAbsent
}

func expectedFormalSetTransition(t *testing.T, st formalMIBPairState, ver Version, oidA, oidB OID, vbs []VarBind) (formalMIBPairState, ErrorStatus, int32) {
	t.Helper()
	for i, vb := range vbs {
		idx := int32(i + 1)
		if isExceptionValue(vb.Value.Type()) || vb.Value.Type() == 0 {
			if ver == Version1 {
				return st, ErrBadValue, idx
			}
			return st, ErrWrongType, idx
		}
		slot := st.a
		if vb.OID.Equal(oidB) {
			slot = st.b
		}
		if !slot.isWritable() {
			if ver == Version1 {
				return st, ErrReadOnly, idx
			}
			return st, ErrNotWritable, idx
		}
	}

	next := st
	for _, vb := range vbs {
		newSlot := slotFromWrittenValue(t, vb.Value)
		if vb.OID.Equal(oidA) {
			next.a = newSlot
		} else {
			next.b = newSlot
		}
	}
	return next, ErrNoError, 0
}

type preparedSetPDU struct {
	ver     Version
	vbs     []VarBind
	rawWire []byte
}

func TestFormalMIBSetAtomicityBFS(t *testing.T) {
	t.Parallel()
	oidA := MustParseOID("1.3.6.1.4.1.9999.1.0")
	oidB := MustParseOID("1.3.6.1.4.1.9999.2.0")
	dynamicFn := func() Value { return Integer(77) }

	setValues := []Value{
		Integer(1),
		OctetString("y"),
		NoSuchObject(),
	}

	var pduVarBinds [][]VarBind
	for _, target := range []OID{oidA, oidB} {
		for _, val := range setValues {
			pduVarBinds = append(pduVarBinds, []VarBind{
				{OID: target.Clone(), Value: val.Clone()},
			})
		}
	}
	oidPairs := [][2]OID{
		{oidA, oidB},
		{oidB, oidA},
		{oidA, oidA},
		{oidB, oidB},
	}
	for _, pair := range oidPairs {
		for _, v1 := range setValues {
			for _, v2 := range setValues {
				pduVarBinds = append(pduVarBinds, []VarBind{
					{OID: pair[0].Clone(), Value: v1.Clone()},
					{OID: pair[1].Clone(), Value: v2.Clone()},
				})
			}
		}
	}

	versions := []Version{Version1, Version2c}
	prepared := make([]preparedSetPDU, 0, len(versions)*len(pduVarBinds))
	for _, ver := range versions {
		for _, vbs := range pduVarBinds {
			raw, err := (Packet{
				Version:   ver,
				Community: "private",
				PDUType:   PDUSetRequest,
				RequestID: 501,
				VarBinds:  vbs,
			}).MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary(ver=%s, vbs=%+v): %v", ver, vbs, err)
			}
			prepared = append(prepared, preparedSetPDU{
				ver:     ver,
				vbs:     vbs,
				rawWire: raw,
			})
		}
	}

	seedSlots := []formalSlotKind{
		slotAbsent,
		slotWritableInt0,
		slotWritableInt1,
		slotWritableOctetX,
		slotReadOnlyInt0,
		slotFuncVal,
	}

	var visited [formalSlotKindCount][formalSlotKindCount]bool
	queue := make([]formalMIBPairState, 0, int(formalSlotKindCount*formalSlotKindCount))
	for _, sa := range seedSlots {
		for _, sb := range seedSlots {
			st := formalMIBPairState{a: sa, b: sb}
			visited[sa][sb] = true
			queue = append(queue, st)
		}
	}
	seedCount := len(queue)
	if seedCount != 36 {
		t.Fatalf("seed state count = %d, want 36", seedCount)
	}

	core := newAgentCore(newUSMProcessorWithSeed(1))
	peerAP := netip.MustParseAddrPort("127.0.0.1:49152")
	now := time.Unix(1700000000, 0).UTC()

	var (
		exploredStates      int
		exploredTransitions int
		statusCounts        = make(map[ErrorStatus]int)
		indexCounts         = make(map[int32]int)
	)

	for head := 0; head < len(queue); head++ {
		st := queue[head]
		exploredStates++

		for _, pdu := range prepared {
			exploredTransitions++
			core.mib = buildFormalMIBStore(st, oidA, oidB, dynamicFn)
			core.requests = nil
			before := deepCloneMIBEntries(core.mib.snapshot())

			step := core.step(now, peerAP, pdu.rawWire)
			if !step.send || len(step.wire) == 0 {
				t.Fatalf("state=%s ver=%s vbs=%+v: Agent core produced no response (discard=%v err=%v)", st, pdu.ver, pdu.vbs, step.discardErr, step.encodeErr)
			}

			resp, err := ParsePacket(step.wire)
			if err != nil {
				t.Fatalf("state=%s ver=%s: ParsePacket(response): %v", st, pdu.ver, err)
			}

			wantNext, wantErr, wantIdx := expectedFormalSetTransition(t, st, pdu.ver, oidA, oidB, pdu.vbs)
			statusCounts[resp.ErrorStatus]++
			indexCounts[resp.ErrorIndex]++

			if resp.Version != pdu.ver || resp.PDUType != PDUGetResponse || resp.RequestID != 501 {
				t.Fatalf("state=%s ver=%s: unexpected response header %+v", st, pdu.ver, resp)
			}
			if resp.ErrorStatus != wantErr || resp.ErrorIndex != wantIdx {
				t.Fatalf("state=%s ver=%s vbs=%+v: status/index = (%s, %d), want (%s, %d)",
					st, pdu.ver, pdu.vbs, resp.ErrorStatus, resp.ErrorIndex, wantErr, wantIdx)
			}
			if len(resp.VarBinds) != len(pdu.vbs) {
				t.Fatalf("state=%s ver=%s: len(resp.VarBinds) = %d, want %d", st, pdu.ver, len(resp.VarBinds), len(pdu.vbs))
			}
			for i := range pdu.vbs {
				if !resp.VarBinds[i].OID.Equal(pdu.vbs[i].OID) || !resp.VarBinds[i].Value.Equal(pdu.vbs[i].Value) {
					t.Fatalf("state=%s ver=%s: resp.VarBinds[%d] = %+v, want %+v",
						st, pdu.ver, i, resp.VarBinds[i], pdu.vbs[i])
				}
			}

			after := core.mib.snapshot()
			if wantErr != ErrNoError {
				if !formalMIBEntriesEqual(before, after) {
					t.Fatalf("state=%s ver=%s vbs=%+v err=(%s, %d): non-atomic partial write mutated mibStore from %+v to %+v",
						st, pdu.ver, pdu.vbs, resp.ErrorStatus, resp.ErrorIndex, before, after)
				}
				continue
			}

			wantStore := buildFormalMIBStore(wantNext, oidA, oidB, dynamicFn)
			if !formalMIBEntriesEqual(after, wantStore.snapshot()) {
				t.Fatalf("state=%s ver=%s vbs=%+v: post-SET mibStore = %+v, want %+v (next=%s)",
					st, pdu.ver, pdu.vbs, after, wantStore.snapshot(), wantNext)
			}

			if !visited[wantNext.a][wantNext.b] {
				visited[wantNext.a][wantNext.b] = true
				queue = append(queue, wantNext)
			}
		}
	}

	if exploredStates != 49 {
		t.Fatalf("BFS explored %d reachable states, want 49", exploredStates)
	}
	if exploredTransitions != 4116 {
		t.Fatalf("BFS explored %d SET transitions, want 4116", exploredTransitions)
	}
	for _, wantStatus := range []ErrorStatus{ErrNoError, ErrBadValue, ErrReadOnly, ErrWrongType, ErrNotWritable} {
		if statusCounts[wantStatus] == 0 {
			t.Fatalf("error status %s was never exercised in SET BFS", wantStatus)
		}
	}
	if indexCounts[0] == 0 || indexCounts[1] == 0 || indexCounts[2] == 0 {
		t.Fatalf("vacuous ErrorIndex coverage: %+v", indexCounts)
	}
}

type formalAgentV3State struct {
	knowsEngine bool
	timeSynced  bool
	latched     bool
	mibVal      uint8
}

func TestFormalAgentV3ProtocolBFS(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	peer := netip.MustParseAddrPort("127.0.0.1:49200")
	oidTarget := MustParseOID("1.3.6.1.4.1.9999.7.0")
	user := V3User{
		Name:         "v3formal",
		AuthProtocol: AuthSHA256,
		AuthPass:     "formal-v3-auth-pass",
		PrivProtocol: PrivAES128,
		PrivPass:     "formal-v3-priv-pass",
	}
	clientUSM := newUSMProcessorWithSeed(101)
	lookup := func(name string, _ []byte) (V3User, bool) {
		return user, name == user.Name
	}

	const (
		actDiscover uint8 = iota
		actTimeSync
		actAuthPrivGet
		actAuthPrivSet
		actAdvanceClockStale
		actHookDropSet
		actHookSendRawSet
		actHookSetErrorSet
		actUnreportableBadEngine
		formalV3ActionCount
	)

	var visited [2][2][2][2]bool
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	mark := func(s formalAgentV3State) bool {
		if visited[b2i(s.knowsEngine)][b2i(s.timeSynced)][b2i(s.latched)][s.mibVal] {
			return false
		}
		visited[b2i(s.knowsEngine)][b2i(s.timeSynced)][b2i(s.latched)][s.mibVal] = true
		return true
	}

	seeds := []formalAgentV3State{
		{knowsEngine: false, timeSynced: false, latched: false, mibVal: 0},
		{knowsEngine: false, timeSynced: false, latched: true, mibVal: 0},
	}
	var queue []formalAgentV3State
	for _, s := range seeds {
		mark(s)
		queue = append(queue, s)
	}

	var (
		exploredStates      int
		exploredTransitions int
		reportOIDCounts     = make(map[string]int)
		getSuccesses        int
		setMutations        int
		hookDrops           int
		hookRawOverrides    int
		hookSetErrors       int
		unreportableDrops   int
	)

	for head := 0; head < len(queue); head++ {
		st := queue[head]
		exploredStates++

		for act := uint8(0); act < formalV3ActionCount; act++ {
			exploredTransitions++

			core := newAgentCore(newUSMProcessorWithSeed(202))
			core.startTime = t0
			if st.latched {
				core.engineBoots = math.MaxInt32
			} else {
				core.engineBoots = 1
			}
			core.mib.set(oidTarget, Integer(int32(st.mibVal)), false)
			core.setUser(user)

			now := t0.Add(500 * time.Second)
			engTime := int32(500)
			clientEngID := []byte{0x80, 0x00, 0xde, 0xad}
			if st.knowsEngine {
				clientEngID = bytes.Clone(core.engineID)
			}
			clientTime := engTime - 200
			if st.timeSynced {
				clientTime = engTime
			}
			clientBoots := core.engineBoots

			next := st
			switch act {
			case actAdvanceClockStale:
				// Pure clock advance by +200s invalidates a previously synced client clock.
				if st.timeSynced {
					next.timeSynced = false
				}
				if mark(next) {
					queue = append(queue, next)
				}
				continue

			case actDiscover:
				raw, err := clientUSM.encodeV3Message(Packet{
					Version:   Version3,
					PDUType:   PDUGetRequest,
					RequestID: 1,
					V3: &V3Header{
						MsgID:         1,
						MaxSize:       v3DefaultMaxSize,
						Flags:         v3FlagReportable,
						SecurityModel: v3SecurityUSM,
					},
				}, nil)
				if err != nil {
					t.Fatalf("encode discovery: %v", err)
				}
				res := core.step(now, peer, raw)
				if !res.recorded || !res.send || res.encodeErr != nil {
					t.Fatalf("state=%+v discover step=%+v", st, res)
				}
				if !core.requests[0].IsDiscovery || core.requests[0].Authenticated {
					t.Fatalf("state=%+v discover record=%+v", st, core.requests[0])
				}
				rep, err := clientUSM.decodeV3Message(res.wire, nil)
				if err != nil || rep.PDUType != PDUReport || len(rep.VarBinds) != 1 || !rep.VarBinds[0].OID.Equal(oidUsmStatsUnknownEngineIDs) {
					t.Fatalf("state=%+v discover report=(%+v, %v)", st, rep, err)
				}
				if rep.V3.EngineTime != engTime || rep.V3.EngineBoots != core.engineBoots {
					t.Fatalf("state=%+v discover report timing=(%d,%d)", st, rep.V3.EngineBoots, rep.V3.EngineTime)
				}
				reportOIDCounts[rep.VarBinds[0].OID.String()]++
				next.knowsEngine = true

			case actTimeSync:
				raw, err := clientUSM.encodeV3Message(Packet{
					Version:   Version3,
					PDUType:   PDUGetRequest,
					RequestID: 2,
					VarBinds:  []VarBind{{OID: oidTarget, Value: Null()}},
					V3: &V3Header{
						MsgID:           2,
						MaxSize:         v3DefaultMaxSize,
						Flags:           v3FlagReportable | v3FlagAuth,
						SecurityModel:   v3SecurityUSM,
						EngineID:        clientEngID,
						EngineBoots:     clientBoots,
						EngineTime:      clientTime,
						UserName:        user.Name,
						ContextEngineID: clientEngID,
					},
				}, &user)
				if err != nil {
					t.Fatalf("encode timeSync: %v", err)
				}
				res := core.step(now, peer, raw)
				if !res.recorded || !res.send || res.encodeErr != nil {
					t.Fatalf("state=%+v timeSync step=%+v", st, res)
				}
				if core.requests[0].Authenticated {
					t.Fatalf("state=%+v timeSync should not authenticate", st)
				}
				reportLookup := v3UserLookup(nil)
				if st.knowsEngine && (!st.timeSynced || st.latched) {
					reportLookup = lookup
				}
				rep, err := clientUSM.decodeV3Message(res.wire, reportLookup)
				if err != nil || rep.PDUType != PDUReport || len(rep.VarBinds) != 1 {
					t.Fatalf("state=%+v timeSync report=(%+v, %v)", st, rep, err)
				}
				reportOIDCounts[rep.VarBinds[0].OID.String()]++
				switch {
				case !st.knowsEngine:
					if !rep.VarBinds[0].OID.Equal(oidUsmStatsUnknownEngineIDs) {
						t.Fatalf("state=%+v want UnknownEngineIDs, got %s", st, rep.VarBinds[0].OID)
					}
				case !st.timeSynced || st.latched:
					if !rep.VarBinds[0].OID.Equal(oidUsmStatsNotInTimeWindows) || rep.V3.Flags&v3FlagAuth == 0 {
						t.Fatalf("state=%+v want auth NotInTimeWindows, got %+v", st, rep)
					}
					if !st.latched {
						next.timeSynced = true
					}
				default:
					if !rep.VarBinds[0].OID.Equal(oidUsmStatsUnsupportedSecLevels) {
						t.Fatalf("state=%+v want UnsupportedSecLevels for authNoPriv on priv user, got %s", st, rep.VarBinds[0].OID)
					}
				}

			case actAuthPrivGet:
				raw, err := clientUSM.encodeV3Message(Packet{
					Version:   Version3,
					PDUType:   PDUGetRequest,
					RequestID: 3,
					VarBinds:  []VarBind{{OID: oidTarget, Value: Null()}},
					V3: &V3Header{
						MsgID:           3,
						MaxSize:         v3DefaultMaxSize,
						Flags:           v3FlagReportable | v3FlagAuth | v3FlagPriv,
						SecurityModel:   v3SecurityUSM,
						EngineID:        clientEngID,
						EngineBoots:     clientBoots,
						EngineTime:      clientTime,
						UserName:        user.Name,
						ContextEngineID: clientEngID,
					},
				}, &user)
				if err != nil {
					t.Fatalf("encode authPrivGet: %v", err)
				}
				res := core.step(now, peer, raw)
				if !res.recorded || !res.send || res.encodeErr != nil {
					t.Fatalf("state=%+v authPrivGet step=%+v", st, res)
				}
				respLookup := v3UserLookup(nil)
				if st.knowsEngine {
					respLookup = lookup
				}
				resp, err := clientUSM.decodeV3Message(res.wire, respLookup)
				if err != nil {
					t.Fatalf("state=%+v decode authPrivGet: %v", st, err)
				}
				if st.knowsEngine && st.timeSynced && !st.latched {
					if resp.PDUType != PDUGetResponse || !core.requests[0].Authenticated || !resp.VarBinds[0].Value.Equal(Integer(int32(st.mibVal))) || resp.V3.EngineTime != engTime {
						t.Fatalf("state=%+v unexpected GET response %+v", st, resp)
					}
					getSuccesses++
				} else {
					if resp.PDUType != PDUReport || core.requests[0].Authenticated {
						t.Fatalf("state=%+v expected Report for unauthorized GET, got %+v", st, resp)
					}
					reportOIDCounts[resp.VarBinds[0].OID.String()]++
				}

			case actAuthPrivSet, actHookDropSet, actHookSendRawSet, actHookSetErrorSet:
				wantNew := 1 - st.mibVal
				switch act {
				case actHookDropSet:
					core.onPacket = func(ex *Exchange) { ex.Drop() }
				case actHookSendRawSet:
					core.onPacket = func(ex *Exchange) { ex.SendRaw([]byte("raw-v3")) }
				case actHookSetErrorSet:
					core.onPacket = func(ex *Exchange) { ex.SetError(ErrGenErr, 1) }
				}
				raw, err := clientUSM.encodeV3Message(Packet{
					Version:   Version3,
					PDUType:   PDUSetRequest,
					RequestID: 4,
					VarBinds:  []VarBind{{OID: oidTarget, Value: Integer(int32(wantNew))}},
					V3: &V3Header{
						MsgID:           4,
						MaxSize:         v3DefaultMaxSize,
						Flags:           v3FlagReportable | v3FlagAuth | v3FlagPriv,
						SecurityModel:   v3SecurityUSM,
						EngineID:        clientEngID,
						EngineBoots:     clientBoots,
						EngineTime:      clientTime,
						UserName:        user.Name,
						ContextEngineID: clientEngID,
					},
				}, &user)
				if err != nil {
					t.Fatalf("encode authPrivSet: %v", err)
				}
				res := core.step(now, peer, raw)
				if !res.recorded || res.encodeErr != nil {
					t.Fatalf("state=%+v act=%d step=%+v", st, act, res)
				}
				entry, ok := core.mib.getEntry(oidTarget)
				if !ok {
					t.Fatalf("state=%+v target OID missing", st)
				}
				authorized := st.knowsEngine && st.timeSynced && !st.latched
				switch act {
				case actAuthPrivSet:
					if !res.send {
						t.Fatalf("state=%+v SET produced no reply", st)
					}
					if authorized {
						if !entry.eval().Equal(Integer(int32(wantNew))) {
							t.Fatalf("state=%+v authorized SET did not mutate MIB", st)
						}
						setMutations++
						next.mibVal = wantNew
					} else if !entry.eval().Equal(Integer(int32(st.mibVal))) {
						t.Fatalf("state=%+v unauthorized SET mutated MIB", st)
					}
				case actHookDropSet:
					if res.send || !entry.eval().Equal(Integer(int32(st.mibVal))) {
						t.Fatalf("state=%+v Drop hook sent=%v or mutated MIB=%v", st, res.send, entry.eval())
					}
					hookDrops++
				case actHookSendRawSet:
					if !res.send || !bytes.Equal(res.wire, []byte("raw-v3")) || !entry.eval().Equal(Integer(int32(st.mibVal))) {
						t.Fatalf("state=%+v SendRaw hook failed: res=%+v mib=%v", st, res, entry.eval())
					}
					hookRawOverrides++
				case actHookSetErrorSet:
					if !res.send || !entry.eval().Equal(Integer(int32(st.mibVal))) {
						t.Fatalf("state=%+v SetError hook mutated MIB or failed to send", st)
					}
					respLookup := v3UserLookup(nil)
					if st.knowsEngine {
						respLookup = lookup
					}
					resp, err := clientUSM.decodeV3Message(res.wire, respLookup)
					if err != nil || resp.ErrorStatus != ErrGenErr || resp.ErrorIndex != 1 {
						t.Fatalf("state=%+v SetError decoded=(%+v, %v)", st, resp, err)
					}
					hookSetErrors++
				}

			case actUnreportableBadEngine:
				raw, err := clientUSM.encodeV3Message(Packet{
					Version:   Version3,
					PDUType:   PDUGetRequest,
					RequestID: 5,
					V3: &V3Header{
						MsgID:         5,
						MaxSize:       v3DefaultMaxSize,
						Flags:         0,
						SecurityModel: v3SecurityUSM,
						EngineID:      []byte{0x80, 0x99},
					},
				}, nil)
				if err != nil {
					t.Fatalf("encode unreportable: %v", err)
				}
				res := core.step(now, peer, raw)
				if !res.recorded || res.send || res.encodeErr != nil {
					t.Fatalf("state=%+v unreportable bad-engine step=%+v", st, res)
				}
				unreportableDrops++
			}

			if mark(next) {
				queue = append(queue, next)
			}
		}
	}

	if exploredStates != 7 {
		t.Fatalf("V3 BFS explored %d states, want 7", exploredStates)
	}
	if exploredTransitions != 7*int(formalV3ActionCount) {
		t.Fatalf("V3 BFS explored %d transitions, want %d", exploredTransitions, 7*int(formalV3ActionCount))
	}
	for _, oid := range []OID{oidUsmStatsUnknownEngineIDs, oidUsmStatsNotInTimeWindows, oidUsmStatsUnsupportedSecLevels} {
		if reportOIDCounts[oid.String()] == 0 {
			t.Fatalf("V3 BFS never exercised report %s", oid)
		}
	}
	if getSuccesses == 0 || setMutations == 0 || hookDrops == 0 || hookRawOverrides == 0 || hookSetErrors == 0 || unreportableDrops == 0 {
		t.Fatalf("vacuous V3 BFS coverage: get=%d set=%d drop=%d raw=%d setErr=%d unrep=%d",
			getSuccesses, setMutations, hookDrops, hookRawOverrides, hookSetErrors, unreportableDrops)
	}
}

func TestFormalTrapReceiverProtocolMatrix(t *testing.T) {
	t.Parallel()

	t0 := time.Unix(1700000000, 0).UTC()
	now := t0.Add(42 * time.Second)
	peer := netip.MustParseAddrPort("192.0.2.55:5162")
	user := V3User{
		Name:         "trapformal",
		AuthProtocol: AuthSHA256,
		AuthPass:     "trap-formal-auth",
		PrivProtocol: PrivAES128,
		PrivPass:     "trap-formal-priv",
	}
	wrongUser := V3User{
		Name:         "trapformal",
		AuthProtocol: AuthSHA256,
		AuthPass:     "wrong-formal-auth",
		PrivProtocol: PrivAES128,
		PrivPass:     "trap-formal-priv",
	}
	clientUSM := newUSMProcessorWithSeed(303)
	lookup := func(name string, _ []byte) (V3User, bool) {
		return user, name == user.Name
	}

	trapVBs := []VarBind{
		{OID: oidSysUpTime, Value: TimeTicks(4200)},
		{OID: oidSnmpTrap, Value: ObjectID("1.3.6.1.6.3.1.1.5.3")},
	}
	mustMarshal := func(p Packet) []byte {
		b, err := p.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary: %v", err)
		}
		return b
	}
	mustEncodeV3 := func(p Packet, u *V3User) []byte {
		b, err := clientUSM.encodeV3Message(p, u)
		if err != nil {
			t.Fatalf("encodeV3Message: %v", err)
		}
		return b
	}

	type trapCase struct {
		name              string
		raw               []byte
		wantImmediate     bool
		wantImmediateAuth bool
		wantImmediateOID  OID
		wantRecord        bool
		wantParseErr      bool
		wantDefaultSend   bool
		wantAckRequestID  int32
		wantAckV3         bool
	}

	cases := []trapCase{
		{
			name: "v1_trap",
			raw: mustMarshal(Packet{
				Version: Version1, Community: "public", PDUType: PDUTrapV1,
				TrapV1: &V1TrapPDU{Enterprise: OID{1, 3, 6, 1, 4, 1, 8072}, AgentAddr: netip.MustParseAddr("10.0.0.1"), GenericTrap: 6, SpecificTrap: 7, Timestamp: 100},
			}),
			wantRecord: true,
		},
		{
			name: "v2c_trap",
			raw: mustMarshal(Packet{
				Version: Version2c, Community: "public", PDUType: PDUTrapV2, RequestID: 10, VarBinds: trapVBs,
			}),
			wantRecord: true,
		},
		{
			name: "v2c_inform",
			raw: mustMarshal(Packet{
				Version: Version2c, Community: "public", PDUType: PDUInformRequest, RequestID: 11, VarBinds: trapVBs,
			}),
			wantRecord: true, wantDefaultSend: true, wantAckRequestID: 11,
		},
		{
			name: "v3_nonreportable_trap_ok",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUTrapV2, RequestID: 12, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 12, MaxSize: v3DefaultMaxSize, Flags: v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM, EngineID: []byte{0x80, 0x01, 0x02}, EngineBoots: 1, EngineTime: 10, UserName: user.Name},
			}, &user),
			wantRecord: true,
		},
		{
			name: "v3_nonreportable_trap_bad_mac",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUTrapV2, RequestID: 13, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 13, MaxSize: v3DefaultMaxSize, Flags: v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM, EngineID: []byte{0x80, 0x01, 0x02}, EngineBoots: 1, EngineTime: 10, UserName: user.Name},
			}, &wrongUser),
			wantRecord: true, wantParseErr: true,
		},
		{
			name: "v3_reportable_discovery",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUInformRequest, RequestID: 14,
				V3: &V3Header{MsgID: 14, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable, SecurityModel: v3SecurityUSM},
			}, nil),
			wantImmediate: true, wantImmediateOID: oidUsmStatsUnknownEngineIDs, wantRecord: false,
		},
		{
			name: "v3_reportable_time_sync",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUInformRequest, RequestID: 15, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 15, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth, SecurityModel: v3SecurityUSM, EngineID: defaultTrapEngineID, EngineBoots: 1, EngineTime: 500, UserName: user.Name},
			}, &user),
			wantImmediate: true, wantImmediateAuth: true, wantImmediateOID: oidUsmStatsNotInTimeWindows, wantRecord: false,
		},
		{
			name: "v3_reportable_bad_mac",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUInformRequest, RequestID: 16, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 16, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM, EngineID: defaultTrapEngineID, EngineBoots: 1, EngineTime: 42, UserName: user.Name},
			}, &wrongUser),
			wantImmediate: true, wantImmediateOID: oidUsmStatsWrongDigests, wantRecord: true, wantParseErr: true,
		},
		{
			name: "v3_reportable_inform_ok",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUInformRequest, RequestID: 17, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 17, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM, EngineID: defaultTrapEngineID, EngineBoots: 1, EngineTime: 42, UserName: user.Name, ContextEngineID: defaultTrapEngineID},
			}, &user),
			wantRecord: true, wantDefaultSend: true, wantAckRequestID: 17, wantAckV3: true,
		},
		{
			name: "v3_reportable_get_ignored",
			raw: mustEncodeV3(Packet{
				Version: Version3, PDUType: PDUGetRequest, RequestID: 18, VarBinds: trapVBs,
				V3: &V3Header{MsgID: 18, MaxSize: v3DefaultMaxSize, Flags: v3FlagReportable | v3FlagAuth | v3FlagPriv, SecurityModel: v3SecurityUSM, EngineID: defaultTrapEngineID, EngineBoots: 1, EngineTime: 42, UserName: user.Name, ContextEngineID: defaultTrapEngineID},
			}, &user),
			wantRecord: false,
		},
		{
			name:         "malformed_ber",
			raw:          []byte{0xff, 0x01},
			wantRecord:   true,
			wantParseErr: true,
		},
		{
			name:         "unsupported_version",
			raw:          mustMarshal(Packet{Version: Version2c, Community: "public", PDUType: PDUTrapV2, RequestID: 19}),
			wantRecord:   true,
			wantParseErr: true,
		},
	}
	// Mutate version integer in the last case to an unsupported value (99).
	cases[len(cases)-1].raw[4] = 99

	type hookKind uint8
	const (
		hookNone hookKind = iota
		hookDrop
		hookSendRaw
		hookCount
	)

	tested := 0
	for _, tc := range cases {
		for hk := hookKind(0); hk < hookCount; hk++ {
			tested++
			core := newTrapCore(newUSMProcessorWithSeed(404))
			core.startTime = t0
			core.setUser(user)

			hookCalled := false
			switch hk {
			case hookDrop:
				core.onTrap = func(ex *TrapExchange) {
					hookCalled = true
					ex.Drop()
				}
			case hookSendRaw:
				core.onTrap = func(ex *TrapExchange) {
					hookCalled = true
					ex.Delay = 50 * time.Millisecond
					ex.SendRaw([]byte("trap-raw"))
				}
			}

			res := core.step(now, peer, tc.raw)
			if res.immediateErr != nil || res.encodeErr != nil {
				t.Fatalf("%s hook=%d unexpected errors: %+v", tc.name, hk, res)
			}
			if (len(res.immediateWire) > 0) != tc.wantImmediate {
				t.Fatalf("%s hook=%d immediateWire len=%d, wantImmediate=%v", tc.name, hk, len(res.immediateWire), tc.wantImmediate)
			}
			if tc.wantImmediate {
				var repLookup v3UserLookup
				if tc.wantImmediateAuth {
					repLookup = lookup
				}
				rep, err := clientUSM.decodeV3Message(res.immediateWire, repLookup)
				if err != nil || rep.PDUType != PDUReport || !rep.VarBinds[0].OID.Equal(tc.wantImmediateOID) || rep.V3.EngineTime != 42 {
					t.Fatalf("%s hook=%d unexpected immediate report: (%+v, %v)", tc.name, hk, rep, err)
				}
				if (rep.V3.Flags&v3FlagAuth != 0) != tc.wantImmediateAuth {
					t.Fatalf("%s hook=%d report auth flag=%v, want %v", tc.name, hk, rep.V3.Flags&v3FlagAuth != 0, tc.wantImmediateAuth)
				}
			}
			if res.recorded != tc.wantRecord {
				t.Fatalf("%s hook=%d recorded=%v, want %v", tc.name, hk, res.recorded, tc.wantRecord)
			}
			if !tc.wantRecord {
				if hookCalled || len(core.traps) != 0 || res.send {
					t.Fatalf("%s hook=%d unrecorded case had side effects: hook=%v traps=%d send=%v", tc.name, hk, hookCalled, len(core.traps), res.send)
				}
				continue
			}

			if len(core.traps) != 1 || res.trap.Seq != 1 || !res.trap.ReceivedAt.Equal(now.UTC()) {
				t.Fatalf("%s hook=%d bad trap record: %+v", tc.name, hk, res.trap)
			}
			if (res.trap.ParseErr != nil) != tc.wantParseErr {
				t.Fatalf("%s hook=%d ParseErr=%v, wantParseErr=%v", tc.name, hk, res.trap.ParseErr, tc.wantParseErr)
			}
			if hk != hookNone && !hookCalled {
				t.Fatalf("%s hook=%d expected onTrap hook invocation", tc.name, hk)
			}

			switch hk {
			case hookNone:
				if res.send != tc.wantDefaultSend {
					t.Fatalf("%s default send=%v, want %v", tc.name, res.send, tc.wantDefaultSend)
				}
				if tc.wantDefaultSend {
					var ack Packet
					var err error
					if tc.wantAckV3 {
						ack, err = clientUSM.decodeV3Message(res.wire, lookup)
					} else {
						ack, err = ParsePacket(res.wire)
					}
					if err != nil || ack.PDUType != PDUGetResponse || ack.RequestID != tc.wantAckRequestID {
						t.Fatalf("%s bad Inform ACK: (%+v, %v)", tc.name, ack, err)
					}
				}
			case hookDrop:
				if res.send {
					t.Fatalf("%s hookDrop still sent response", tc.name)
				}
			case hookSendRaw:
				if !res.send || !bytes.Equal(res.wire, []byte("trap-raw")) || res.delay != 50*time.Millisecond {
					t.Fatalf("%s hookSendRaw got %+v", tc.name, res)
				}
			}
		}
	}

	if tested != len(cases)*int(hookCount) {
		t.Fatalf("tested %d matrix entries, want %d", tested, len(cases)*int(hookCount))
	}
}
