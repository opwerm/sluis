module sluis.id/tools/auditlog

go 1.27.0

toolchain go1.27.5

require (
	// audit's config module at its release v0.30.0 (record 0023, the AuditLog of audit.config.v1alpha1; record 0041, the plain document it reads).
	github.com/truvity/audit/config v0.30.0
	google.golang.org/protobuf v1.36.12
	sluis.id v0.0.0
)

require (
	atoom.id/common v0.28.0 // indirect
	atoom.id/socket v0.28.0 // indirect
	atoom.id/source v0.28.0 // indirect
	atoom.id/source/appconfig v0.24.0 // indirect
	connectrpc.com/connect v1.21.1 // indirect
	github.com/aws/aws-sdk-go-v2 v1.48.0 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/appconfigdata v1.32.11 // indirect
	github.com/aws/smithy-go v1.28.9 // indirect
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace sluis.id => ../..
