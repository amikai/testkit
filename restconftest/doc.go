// Package restconftest provides an in-process HTTP and HTTPS test server shell
// for testing RESTCONF clients against a caller-supplied [net/http.Handler].
//
// Use [NewServer], [NewTLSServer], or [NewMTLSServer] in tests, or
// [NewUnstartedServer] to configure [Server.Listener], [Server.TLS],
// credentials, or hooks before calling [Server.Start]. Pass nil as the handler
// to answer authenticated requests with an RFC 8040 501 operation-not-supported
// error until [Server.SetHandler] installs one.
//
// # YANG schema boundary
//
// restconftest has no YANG parser, schema compiler, or built-in RESTCONF
// datastore. Plug in an external [net/http.Handler] backed by a YANG parser or
// RESTCONF library in your test module (such as github.com/freeconf/yang,
// github.com/freeconf/restconf, github.com/openconfig/goyang, or an internal
// tool) or a focused stub handler for the endpoints your test exercises:
//
//   - restconftest owns transport (TCP, TLS, mTLS, wiretest, and
//     testing/synctest), ephemeral loopback and client certificates
//     ([Server.CertPool], [Server.ClientTLSConfig], [Server.IssueClientCert],
//     [Server.Client]), the 10 MiB request body cap (413 too-big), optional
//     HTTP Basic ([Server.SetUser]), Bearer ([Server.SetToken]), and RFC 8040
//     §2.5 TLS client certificate ([Server.SetClientCertUser]) authentication
//     (skipping /.well-known/host-meta per RFC 8040 §3.1), fault injection
//     ([Server.SetOnRequest], [Server.SetDelay], [Exchange.Drop],
//     [Exchange.SendRaw], [Exchange.RespondError]), streaming
//     [net/http.Flusher] support, panic recovery, and request recording
//     ([Server.Requests], [Server.ResetRequests], [Server.WaitForRequest]).
//   - The caller-supplied [net/http.Handler] owns discovery, datastore routing,
//     YANG schema parsing and validation, list keys, query parameters, payload
//     encoding, YANG Patch, RPCs and actions, and SSE event streams.
//
// # testing/synctest
//
// Inside a [testing/synctest] bubble, use the in-memory transports from
// [github.com/amikai/testkit/wiretest]. Construct a [Server] with
// [NewUnstartedServer] and assign a listener from wiretest.NewNet (via
// MustListen) or wiretest.NewPipeListener (optionally wrapped with
// wiretest.WrapListener) to [Server.Listener] before calling [Server.Start].
// [Server.Client] automatically dials through virtual listeners that implement
// DialContext and closes idle keep-alive connections on [Server.Close].
package restconftest
