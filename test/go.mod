module github.com/amikai/testkit/test

go 1.27.4

replace github.com/amikai/testkit => ../

require (
	github.com/Juniper/go-netconf v0.3.1
	github.com/RackSec/srslog v0.0.0-20180709174129-a4725f04ec91
	github.com/amikai/testkit v0.0.0-00010101000000-000000000000
	github.com/beevik/ntp v1.6.0
	github.com/crewjam/rfc5424 v0.1.0
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6
	github.com/emersion/go-smtp v0.26.0
	github.com/gosnmp/gosnmp v1.47.0
	github.com/miekg/dns v1.1.74
	github.com/scrapli/scrapligo v1.4.5
	github.com/stretchr/testify v1.12.1
	github.com/wneessen/go-mail v0.8.2
	github.com/xhit/go-simple-mail/v2 v2.17.0
	golang.org/x/crypto v0.60.0
	gopkg.in/gomail.v2 v2.0.0-20160411212932-81ebce5c23df
	layeh.com/radius v0.0.0-20231213012653-1006025d24f8
	nemith.io/netconf v0.0.4
	pgregory.net/rapid v1.3.0
)

require (
	github.com/creack/pty v1.1.23 // indirect
	github.com/go-test/deep v1.1.2 // indirect
	github.com/nwaples/tacplus v0.0.3 // indirect
	github.com/sirikothe/gotextfsm v1.0.1-0.20200816110946-6aa2cfd355e4 // indirect
	github.com/toorop/go-dkim v0.0.0-20201103131630-e1cd1a0a5208 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	gopkg.in/alexcesaro/quotedprintable.v3 v3.0.0-20150716171945-2caba252f4dc // indirect
)
