package wiretest

import (
	"context"
	"net"
)

// init runs Go's sync.Once setup for resolvConf.ch in net/dnsclient_unix.go and
// nssConfig.ch in net/nss.go before any testing/synctest bubble starts. Go's
// net package allocates both package-global semaphore channels with buffer size
// 1 on the first pure-Go lookup. If that first lookup runs inside a
// testing/synctest bubble, runtime/chan.go binds those channels to that bubble
// and aborts with a runtime fatal error when a later bubble uses net.Resolver.
func init() {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		},
	}
	_, _ = r.LookupAddr(context.Background(), "203.0.113.254")
	_, _ = r.LookupTXT(context.Background(), "wiretest.invalid.")
}
