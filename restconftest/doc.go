// Package restconftest provides an in-process RESTCONF server (RFC 8040) with
// NMDA datastore extensions (RFC 8527) over HTTP or HTTPS for testing RESTCONF
// clients.
//
// Use [NewServer], [NewTLSServer], or [NewMTLSServer] in tests, or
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
//     under {root}/data and {root}/data/{path}. Go datastore APIs
//     ([Server.SetResource], [Server.Resource], [Server.DeleteResource])
//     follow RFC 8040 URI path syntax: '/', ',', and '%' inside list key values
//     must be percent-encoded (%2F, %2C, %25).
//   - POST to a datastore or existing parent creates one child and returns
//     its URI in Location. Nested children share their enclosing document's
//     encoding, ETag, and modification time. Top-level list entries are stored
//     independently at list=key rather than under a top-level array document.
//     A GET on the datastore without an explicit root combines wrapped
//     top-level resources in the requested encoding. Independently seeded flat
//     fixtures take precedence at their exact paths; avoid mixing an explicit
//     root ("") with standalone top-level resources in the same datastore.
//   - POST accepts a JSON member or XML element. A singleton JSON array
//     represents one list or leaf-list entry. Without [Server.SetListKeys],
//     the first matching leaf among name, id, index, key, ip, and prefix
//     supplies the key; configure [Server.SetListKeys] for custom or composite
//     list keys. An object in an array without a usable key is rejected. XML
//     elements without a recognized key are treated as unkeyed nodes. The last
//     URI component of an XML namespace supplies the module name when it is a
//     valid YANG identifier.
//   - PUT and YANG Patch values that name another node, or whose list keys
//     differ from the target, get 400 invalid-value (RFC 8040 §4.5). The
//     server has no schema, so it accepts unwrapped JSON values, entries
//     without a recognizable key, and, without [Server.SetListKeys], entries
//     that hold the wanted key value in another leaf. Resources stored
//     through the Go API are not checked.
//   - Plain PATCH uses the stored encoding. For wrapped JSON containers and
//     individual list entries, PATCH merges the inner object and preserves
//     the wrapper. Object members merge recursively by exact name and array
//     members are replaced. Scalar leaves require a single matching member
//     with a scalar value. Enclosing list keys are preserved on nested writes,
//     JSON standalone list-entry plain PATCH, and YANG Patch edits beneath
//     keyed list entries (unwrapped flat fixtures and XML plain PATCH are not
//     schema-validated). XML roots must match by namespace URI and local name.
//     XML siblings merge by qualified name, without YANG schema or list-key
//     resolution.
//   - RFC 8072 YANG Patch in JSON/XML supports whole-resource edits for
//     both encodings. Sub-resource targets operate on stored JSON resources.
//     List targets and insertion points honor [Server.SetListKeys]. A merge
//     updates list entries with the same key and appends other list and
//     leaf-list entries, with the key rules above: without
//     [Server.SetListKeys], an XML container with a leaf such as name counts
//     as a list entry, and a sole XML leaf is replaced, not appended.
//   - Query parameters (RFC 8040 §4.8): content (config, nonconfig, all),
//     depth (1..65535 or unbounded), and fields filtering on JSON and XML.
//   - Event notifications (RFC 8040 §6.2–§6.4): Server-Sent Events (SSE) at
//     GET {root}/streams/{stream}[/{json|xml}] with start-time/stop-time replay,
//     [Server.AddStream], [Server.Notify], and [Server.NotifyStream]. The filter
//     parameter is not evaluated as XPath: a notification matches if its
//     payload contains the filter as plain text, so a real XPath filter is
//     accepted but usually matches nothing.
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
