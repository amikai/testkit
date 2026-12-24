//go:build !go1.27

package tlstest

import (
	"crypto/tls"
	"crypto/x509"
)

// The fields handled in clone_go127.go do not exist before Go 1.27.

func cloneCertificateGo127Fields(_, _ *x509.Certificate) {}

func cloneConnectionStateGo127Fields(_, _ *tls.ConnectionState) {}
