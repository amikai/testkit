// Package restconftest provides an in-process RESTCONF server (RFC 8040) with
// NMDA datastore extensions (RFC 8527) over HTTP or HTTPS for testing RESTCONF
// clients.
//
// Use [NewTestServer] or [NewTestTLSServer] in tests, [NewServer] or
// [NewTLSServer] without a [testing.TB], and [NewUnstartedServer] to configure
// [Server.Listener], [Server.TLS], [Server.RootPath], resources, credentials,
// or hooks before calling [Server.Start].
//
// # Supported RESTCONF Surface
//
//   - Discovery: GET /.well-known/host-meta (RFC 8040 §3.1 XRD) and
//     GET {root}/yang-library-version (RFC 8525).
//   - Unified datastore: GET, HEAD, OPTIONS, POST, PUT, PATCH (JSON merge
//     patch), and DELETE under {root}/data and {root}/data/{path}.
//   - NMDA datastores (RFC 8527): {root}/ds/ietf-datastores:{running|candidate|
//     intended|operational|startup}[/{path}], enforcing read-only semantics on
//     operational and intended datastores.
//   - RPC operations: POST {root}/operations/{name} dispatched to handlers
//     registered via [Server.SetOperation].
//   - Preconditions and negotiation: ETag, Last-Modified, If-Match (412),
//     If-None-Match (304), Accept negotiation between application/yang-data+json
//     and application/yang-data+xml (406), and RFC 8040 §7 error envelopes.
//   - Authentication: optional HTTP Basic ([Server.SetUser]) and Bearer token
//     ([Server.SetToken]) enforcement returning 401 with access-denied errors.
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
