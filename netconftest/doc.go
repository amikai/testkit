// Package netconftest provides an in-process NETCONF server (RFC 6241) test
// double, reached over the SSH "netconf" subsystem (RFC 6242), for testing
// NETCONF clients and the applications built on them.
//
// # Quick start
//
// Start a server bound to a test, seed a datastore, and point the client at
// srv.Addr with an SSH config that pins the generated host key:
//
//	srv := netconftest.NewTestServer(t)
//	srv.SetUser("admin", "admin")
//	srv.SetConfig(netconftest.Running, `<system xmlns="urn:example:sys"><hostname>r1</hostname></system>`)
//
//	cfg := srv.ClientConfig("admin", "admin") // *ssh.ClientConfig
//	// Dial srv.Addr with the client under test, then assert on what it sent:
//	r, err := srv.WaitRPC(t.Context(), func(r netconftest.RPC) bool { return r.Operation == "edit-config" })
//
// While no user is registered the server accepts any SSH client without
// authentication, which suits the OpenSSH client ("ssh -s host netconf").
//
// # Sessions and framing
//
// Each SSH session channel that requests the "netconf" subsystem is one
// NETCONF session with a server-wide session-id starting at 1. The server
// sends its hello at once and reads the client hello. When both sides
// advertise base:1.1, both directions switch to chunked framing; otherwise
// both use the base:1.0 end-of-message delimiter. A client hello without a
// common base version, or with a session-id, ends the session. Server.Sessions
// reports the client capabilities and the negotiated framing.
//
// Every reply echoes all attributes of its <rpc>, including namespace
// declarations, and reuses the request's prefix, so <nc:rpc> is answered with
// <nc:rpc-reply>. A missing message-id, a missing operation element, or a
// second operation gets an rpc-error and the session continues. XML that is
// not well-formed gets malformed-message on base:1.1; base:1.0 has no such
// error, so the session ends. Broken framing ends the session. Well-formedness
// is checked strictly enough that stored and echoed XML parses with libxml2,
// except that names are limited to the XML 1.0 Fourth Edition characters
// that encoding/xml accepts.
//
// # Datastores and built-in operations
//
// Server.Capabilities decides which datastores and operations exist (see
// DefaultCapabilities). The running datastore always exists; candidate and
// startup exist only when their capabilities are advertised. Datastore
// contents are opaque XML: SetConfig stores it and get-config returns it
// inside <data>. A candidate that has not been written tracks running.
//
// The built-in operations are get, get-config, edit-config, copy-config,
// delete-config, lock, unlock, commit, discard-changes, validate,
// close-session, kill-session, and create-subscription (RFC 5277). Others get
// operation-not-supported. Locks follow RFC 6241 §7.5: lock-denied names the
// holder in error-info, writes to a datastore locked by another session get
// in-use, and a session's locks are released when it ends or is killed.
//
// The server has no YANG schema, so it cannot apply edit-config merge
// semantics or evaluate filters. The built-in edit-config checks the target
// and its lock, records the request, and answers <ok/> without changing the
// datastore; get and get-config ignore filters and return the whole
// datastore. Model either with SetRPCHandler.
//
// # Handlers and fault injection
//
// SetRPCHandler installs a function that sees every parsed request before the
// built-in operations. It may answer with Request.ReplyOK, ReplyData,
// ReplyError, or Reply, drop the session with Disconnect, write malformed
// bytes with SendRaw, or return without choosing to let the built-in
// operation answer. Request.Delay postpones the reply. A handler typically
// implements edit-config by calling SetConfig, or rejects a commit with an
// application rpc-error.
//
// Notify sends a notification to every session with an active subscription.
// With CapInterleave advertised (the default), subscribed sessions keep
// accepting RPCs; without it they accept only close-session and answer other
// RPCs with resource-denied.
//
// # testing/synctest
//
// Inside a testing/synctest bubble, use NewUnstartedServer, assign a
// wiretest.PipeListener to Listener before Start, and dial with the
// listener's DialContext. Handler delays then run on the bubble's virtual
// clock.
package netconftest
