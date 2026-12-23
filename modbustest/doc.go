// Package modbustest provides an in-process Modbus TCP and Modbus/TCP Security
// (MBAPS) test double for testing industrial and network management clients.
//
// Use [NewTestServer], [NewTestTLSServer], or [NewTestMTLSServer] in tests,
// [NewServer], [NewTLSServer], or [NewMTLSServer] without a [testing.TB], and
// [NewUnstartedServer] to configure [Server.Listener], [Server.TLS],
// [Server.StrictAddressing], [Server.MaxPDULength], [Server.ErrorLog], data
// tables, delays, or hooks before calling [Server.Start].
//
// # Supported Modbus Surface
//
//   - Transport and framing: 7-byte MBAP header + PDU framing over TCP (Modbus
//     Messaging on TCP/IP V1.0b) and TLS 1.2+ / mTLS (Modbus/TCP Security
//     Protocol V21), including client X.509 Role OID (`1.3.6.1.4.1.50316.802.1`)
//     issuance ([Server.IssueClientCertWithRole]) and inspection ([CertRole],
//     [Exchange.ClientRole], [RecordedRequest.ClientRole]).
//   - Data access function codes (Modbus Application Protocol V1.1b3):
//     [FuncReadCoils] (0x01), [FuncReadDiscreteInputs] (0x02),
//     [FuncReadHoldingRegisters] (0x03), [FuncReadInputRegisters] (0x04),
//     [FuncWriteSingleCoil] (0x05), [FuncWriteSingleRegister] (0x06),
//     [FuncWriteMultipleCoils] (0x0F), [FuncWriteMultipleRegisters] (0x10),
//     [FuncMaskWriteRegister] (0x16), and [FuncReadWriteMultipleRegisters]
//     (0x17, atomic write-before-read).
//   - Device identification: [FuncEncapsulatedInterface] (0x2B) with MEI type
//     [MEIReadDeviceID] (0x0E) supporting Basic, Regular, Extended, and
//     Specific object access ([Server.SetDeviceIdentification]).
//   - Data model and multi-unit gateways: sparse 64K default tables with
//     optional [Server.StrictAddressing], isolated per-unit tables via
//     [Server.Unit], unit allowlists returning
//     [ExceptionGatewayTargetDeviceFailedToRespond] (0x0B) via
//     [Server.SetAllowedUnits], and 32/64-bit [WordOrder] register codecs.
//   - Fault injection and inspection: [Server.CertPool],
//     [Server.ClientTLSConfig], [Server.IssueClientCert], [Server.SetDelay],
//     [Server.SetOnRequest] ([Exchange.Drop], [Exchange.ReplyException],
//     [Exchange.ReplyPDU], [Exchange.SendRaw], [Exchange.ProcessingDelay],
//     [Exchange.CloseConn]), [Server.RequestCount], [Server.Requests],
//     [Server.ResetRequests], and [Server.WaitForRequest].
//
// # Out of Scope
//
//   - Physical RS-232/RS-485 serial line, Modbus RTU CRC-16, and Modbus ASCII.
//   - Serial-line-only diagnostics (0x07, 0x08, 0x0B, 0x0C, 0x11), File Record
//     access (0x14, 0x15), and FIFO Queue (0x18).
//   - Built-in Role-to-FunctionCode RBAC policy engine (inspect
//     [Exchange.ClientRole] inside [Server.SetOnRequest] when testing custom
//     authorization policies).
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer], assign a listener from wiretest.NewNet (via MustListen)
// or wiretest.NewPipeListener (optionally wrapped with wiretest.WrapListener)
// to [Server.Listener] before calling [Server.Start], and dial through
// wiretest.Net.DialContext or the listener's DialContext method.
package modbustest
