// Package tacacstest provides an in-process TACACS+ server (RFC 8907) and
// TACACS+ over TLS server (RFC 9887) for testing AAA clients.
//
// Use [NewTestServer], [NewTestTLSServer], or [NewTestMTLSServer] in tests,
// [NewServer], [NewTLSServer], or [NewMTLSServer] without a [testing.TB], and
// [NewUnstartedServer] to configure
// [Server.Listener], [Server.TLS], [Server.Secret], users, delays, or hooks
// before calling [Server.Start].
//
// # Supported TACACS+ Surface
//
//   - Transport and framing: TCP (RFC 8907) and TLS 1.3 (RFC 9887), 12-byte
//     header encoding/decoding, MD5 pseudo-pad body obfuscation (§4.5),
//     [FlagUnencrypted] handling, and single-connect negotiation
//     ([FlagSingleConnect], §4.3).
//   - Authentication: ASCII multi-round login (with empty or pre-filled user,
//     abort flag) and enable service, PAP single-round, and CHAP MD5
//     verification (constant-time).
//   - Authorization: user lookup returning [AuthorStatusPassAdd] with
//     configured AV pairs (and optional priv-lvl) or [AuthorStatusFail].
//   - Accounting: Start, Stop, and Watchdog requests returning
//     [AcctStatusSuccess].
//   - Fault injection and inspection: [Server.CertPool],
//     [Server.ClientTLSConfig], [Server.IssueClientCert], [Server.SetDelay],
//     [Server.SetOnPacket] ([Exchange.Drop],
//     [Exchange.SendRaw], typed reply helpers, [Exchange.ProcessingDelay],
//     [Exchange.CloseConn]), [Server.RequestCount], [Server.Records],
//     [Server.ResetRecords], and [Server.WaitFor].
//
// # Out of Scope
//
//   - Legacy RFC 1492 TACACS.
//   - Vendor-specific AV pair semantics.
//   - MS-CHAP / MS-CHAPv2 / ARAP authentication exchanges.
//   - Built-in RBAC policy engine.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], assign a listener from wiretest.NewNet (via MustListen)
// or wiretest.NewPipeListener (optionally wrapped with wiretest.WrapListener)
// to [Server.Listener] before calling [Server.Start], and dial through
// wiretest.Net.DialContext or the listener's DialContext method.
package tacacstest
