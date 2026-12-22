// Package restconftest provides an in-process RESTCONF server (RFC 8040) with
// NMDA datastore extensions (RFC 8527) over HTTP or HTTPS for testing RESTCONF
// clients.
//
// Use [NewTestServer], [NewTestTLSServer], or [NewTestMTLSServer] in tests,
// [NewServer], [NewTLSServer], or [NewMTLSServer] without a [testing.TB], and
// [NewUnstartedServer] to configure
// [Server.Listener], [Server.TLS], [Server.RootPath], resources, credentials,
// or hooks before calling [Server.Start].
//
// # Supported RESTCONF Surface
//
//   - Discovery: GET /.well-known/host-meta (RFC 8040 §3.1 XRD),
//     GET {root}/yang-library-version (RFC 8525), and stream discovery at
//     GET {root}/data/ietf-restconf-monitoring:restconf-state/streams.
//   - Unified datastore: GET, HEAD, OPTIONS, POST, PUT, PATCH, and DELETE
//     under {root}/data and {root}/data/{path}.
//   - Plain PATCH uses the stored encoding. JSON objects merge recursively
//     by exact member name and arrays are replaced. XML roots must match by
//     namespace URI and local name. XML siblings merge by qualified name,
//     without YANG schema or list-key resolution.
//   - RFC 8072 YANG Patch in JSON/XML supports whole-resource edits for
//     both encodings. Sub-resource targets operate on stored JSON resources.
//   - Query parameters (RFC 8040 §4.8): content (config, nonconfig, all),
//     depth (1..65535 or unbounded), and fields filtering on JSON and XML.
//   - Event notifications (RFC 8040 §6.2–§6.4): Server-Sent Events (SSE) at
//     GET {root}/streams/{stream}[/{json|xml}] with start-time/stop-time replay,
//     filter matching, [Server.AddStream], [Server.Notify], and [Server.NotifyStream].
//   - NMDA datastores (RFC 8527): {root}/ds/ietf-datastores:{running|candidate|
//     intended|operational|startup}[/{path}], enforcing read-only semantics on
//     operational and intended datastores.
//   - RPC operations: POST {root}/operations/{name} dispatched to handlers
//     registered via [Server.SetOperation].
//   - Preconditions and negotiation: ETag, Last-Modified, If-Match (412),
//     If-None-Match (304), Accept-Patch, Accept negotiation between
//     application/yang-data+json and application/yang-data+xml (406), and
//     RFC 8040 §7 / RFC 8072 §2.3 error envelopes.
//   - Authentication: optional HTTP Basic ([Server.SetUser]), Bearer token
//     ([Server.SetToken]), and RFC 8040 §2.5 TLS client certificate
//     ([Server.SetClientCertUser]) enforcement returning 401 with
//     access-denied errors.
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
