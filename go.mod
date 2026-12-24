module github.com/opwerm/sluis/v2

go 1.27.0

toolchain go1.27.5

require (
	connectrpc.com/connect v1.21.1
	filippo.io/torchwood v0.11.0
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/go-webauthn/webauthn v0.18.2
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/transparency-dev/formats v0.1.1
	github.com/truvity/atoom/blob v0.23.0
	github.com/truvity/atoom/common v0.23.0
	github.com/truvity/atoom/destination v0.23.0
	github.com/truvity/atoom/key v0.23.0
	github.com/truvity/atoom/key/pinrelease v0.23.0
	github.com/truvity/atoom/key/slotplan v0.23.0
	github.com/truvity/atoom/key/software v0.23.0
	github.com/truvity/atoom/key/yubikeypiv v0.23.0
	github.com/truvity/atoom/socket v0.23.0
	github.com/truvity/atoom/source v0.23.0
	github.com/truvity/atoom/store v0.23.0
	github.com/truvity/atoom/transport v0.23.0
	github.com/truvity/audit/emitter v0.21.0
	go.yaml.in/yaml/v3 v3.0.6
	golang.org/x/mod v0.44.0
	google.golang.org/protobuf v1.36.12
)

require (
	filippo.io/mldsa v0.0.0-20260215214346-43d0283efc3e // indirect
	github.com/fxamacker/cbor/v2 v2.9.4 // indirect
	github.com/go-piv/piv-go/v2 v2.6.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.3.1 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/gowebpki/jcs v1.0.2 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/truvity/atoom/driver v0.23.0 // indirect
	github.com/truvity/atoom/key/pivattest v0.23.0 // indirect
	github.com/truvity/atoom/strictjson v0.23.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

tool connectrpc.com/connect/cmd/protoc-gen-connect-go
