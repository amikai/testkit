module github.com/amikai/testkit/test

go 1.27.5

replace github.com/amikai/testkit => ../

require (
	codeberg.org/miekg/dns v0.6.158
	github.com/AdguardTeam/dnsproxy v0.87.1
	github.com/Juniper/go-netconf v0.3.1
	github.com/RackSec/srslog v0.0.0-20180709174129-a4725f04ec91
	github.com/amikai/testkit v0.0.0-00010101000000-000000000000
	github.com/appleboy/easyssh-proxy v1.5.4
	github.com/at-wat/mqtt-go v0.19.6
	github.com/beevik/ntp v1.6.0
	github.com/bradfitz/gomemcache v0.0.0-20260422231931-4d751bb6e37c
	github.com/crewjam/rfc5424 v0.1.0
	github.com/domodwyer/mailyak/v3 v3.6.2
	github.com/eclipse/paho.golang v0.24.0
	github.com/eclipse/paho.mqtt.golang v1.5.2
	github.com/emersion/go-imap/v2 v2.0.0-beta.10
	github.com/emersion/go-milter v0.5.0
	github.com/emersion/go-sasl v0.0.0-20241020182733-b788ff22d5a6
	github.com/emersion/go-smtp v0.26.0
	github.com/facebook/time v0.0.0-20261223104048-fc3696acc7e5
	github.com/facebookincubator/tacquito v0.0.0-20261222151048-580a1b9e9b48
	github.com/fluent/fluent-logger-golang v1.10.2
	github.com/freeconf/restconf v0.0.0-20251026233019-dec59713048e
	github.com/freeconf/yang v0.0.0-20240722123345-493940563c44
	github.com/go-asn1-ber/asn1-ber v1.5.8
	github.com/go-ldap/ldap/v3 v3.4.15
	github.com/go-redsync/redsync/v4 v4.18.2
	github.com/go-stomp/stomp/v3 v3.2.1
	github.com/go-zookeeper/zk v1.0.4
	github.com/goburrow/modbus v0.1.0
	github.com/gomodule/redigo v1.9.3
	github.com/google/goexpect v0.0.0-20210430020637-ab937bf7fd6f
	github.com/gorcon/rcon v1.4.0
	github.com/gosnmp/gosnmp v1.47.0
	github.com/grid-x/modbus v1.5.1
	github.com/hashicorp/yamux v0.1.2
	github.com/jlaffaye/ftp v0.2.4
	github.com/jordan-wright/email v4.0.1-0.20210109023952-943e75fe5223+incompatible
	github.com/k-sone/snmpgo v3.2.0+incompatible
	github.com/launchdarkly/eventsource v1.14.3
	github.com/leodido/go-syslog/v4 v4.6.0
	github.com/linxGnu/gosmpp v0.3.1
	github.com/melbahja/goph/v2 v2.0.3
	github.com/miekg/dns v1.1.74
	github.com/nats-io/nats.go v1.56.0
	github.com/netascode/go-restconf v0.1.18
	github.com/nsqio/go-nsq v1.1.0
	github.com/nwaples/tacplus v0.0.3
	github.com/percipia/eslgo v1.5.4
	github.com/pin/tftp/v3 v3.2.0
	github.com/pion/dtls/v3 v3.1.14
	github.com/pion/logging v0.2.4
	github.com/pion/sctp v1.12.3
	github.com/pion/turn/v5 v5.1.5
	github.com/pkg/sftp v1.13.13
	github.com/prometheus/blackbox_exporter v0.30.0
	github.com/prometheus/client_golang v1.25.0
	github.com/prometheus/common v0.74.0
	github.com/prometheus/snmp_exporter v0.31.0
	github.com/rabbitmq/amqp091-go v1.17.0
	github.com/redis/go-redis/v9 v9.24.1
	github.com/redis/rueidis v1.0.81
	github.com/rs/zerolog v1.35.1
	github.com/rumblefrog/go-a2s v1.0.3
	github.com/sasha-s/go-deadlock v0.3.9
	github.com/scrapli/scrapligo v1.4.6-0.20261224164902-f410d6a4bcc4
	github.com/segmentio/kafka-go v0.4.51
	github.com/simonvetter/modbus v1.6.4
	github.com/sirupsen/logrus v1.10.2
	github.com/sourcegraph/jsonrpc2 v0.2.5
	github.com/stretchr/testify v1.12.1
	github.com/things-go/go-socks5 v0.1.4
	github.com/thoj/go-ircevent v0.0.0-20261108162044-6fe0dcc50272
	github.com/tmaxmax/go-sse v0.12.0
	github.com/txthinking/socks5 v0.0.0-20260601051520-339b044ab0eb
	github.com/wneessen/go-mail v0.8.3-0.20261224121044-d81a168d63ab
	github.com/wxccs/radius v1.1.0
	github.com/xhit/go-simple-mail/v2 v2.17.0
	github.com/xtaci/smux v1.5.63
	golang.org/x/crypto v0.62.0
	gopkg.in/gomail.v2 v2.0.0-20160411212932-81ebce5c23df
	layeh.com/radius v0.0.0-20231213012653-1006025d24f8
	nemith.io/netconf v0.1.0
	pgregory.net/rapid v1.3.0
)

require (
	cel.dev/cel-go v0.33.4 // indirect
	cel.dev/expr v0.25.3 // indirect
	github.com/AdguardTeam/dnscrypt v0.0.3 // indirect
	github.com/AdguardTeam/golibs v0.35.22 // indirect
	github.com/Azure/go-ntlmssp v0.1.1 // indirect
	github.com/ScaleFT/sshkeys v1.4.0 // indirect
	github.com/alecthomas/kingpin/v2 v2.4.0 // indirect
	github.com/alecthomas/units v0.0.0-20240927000941-0f3dac36c52b // indirect
	github.com/ameshkov/dnsstamps v1.0.3 // indirect
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/antlr4-go/antlr/v4 v4.13.1 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/creack/pty v1.1.23 // indirect
	github.com/dchest/bcrypt_pbkdf v0.0.0-20150205184540-83f37f9c154a // indirect
	github.com/emersion/go-message v0.18.2 // indirect
	github.com/geoffgarside/ber v1.2.0 // indirect
	github.com/go-test/deep v1.1.2 // indirect
	github.com/goburrow/serial v0.1.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/golang/snappy v0.0.1 // indirect
	github.com/google/goterm v0.0.0-20190703233501-fc88cf888a3f // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4 // indirect
	github.com/grid-x/serial v0.0.0-20211107191517-583c7356b3aa // indirect
	github.com/itchyny/timefmt-go v0.1.9 // indirect
	github.com/jpillora/backoff v1.0.0 // indirect
	github.com/klauspost/compress v1.20.1 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/leodido/ragel-machinery v0.0.0-20190525184631-5f46317e436b // indirect
	github.com/mattn/go-colorable v0.1.14 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/mwitkow/go-conntrack v0.0.0-20190716064945-2f068394615f // indirect
	github.com/nats-io/nkeys v0.4.16 // indirect
	github.com/nats-io/nuid v1.0.1 // indirect
	github.com/orcaman/concurrent-map/v2 v2.0.1 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/patrickmn/go-cache v2.1.0+incompatible // indirect
	github.com/petermattis/goid v0.0.0-20250813065127-a731cc31b4fe // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/pierrec/lz4/v4 v4.1.15 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/stun/v4 v4.0.1 // indirect
	github.com/pion/transport/v5 v5.1.7 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.1 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.66.0 // indirect
	github.com/robfig/cron/v3 v3.0.1 // indirect
	github.com/sirikothe/gotextfsm v1.0.1-0.20200816110946-6aa2cfd355e4 // indirect
	github.com/tidwall/gjson v1.20.2 // indirect
	github.com/tidwall/match v1.2.0 // indirect
	github.com/tidwall/pretty v1.3.0 // indirect
	github.com/tidwall/sjson v1.2.9 // indirect
	github.com/tinylib/msgp v1.3.0 // indirect
	github.com/toorop/go-dkim v0.0.0-20201103131630-e1cd1a0a5208 // indirect
	github.com/txthinking/runnergroup v0.0.0-20210608031112-152c7c4432bf // indirect
	github.com/wlynxg/anet v0.0.5 // indirect
	github.com/xhit/go-str2duration/v2 v2.1.0 // indirect
	github.com/xtaci/xlib-go v1.0.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.yaml.in/yaml/v2 v2.4.5 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/exp v0.0.0-20261109185158-a52e3aef5920 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20261110000943-09e21b237f2c // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261110000943-09e21b237f2c // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gopkg.in/alexcesaro/quotedprintable.v3 v3.0.0-20150716171945-2caba252f4dc // indirect
)
