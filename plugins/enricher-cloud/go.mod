module github.com/dusto/sigils/plugins/enricher-cloud

go 1.27

require (
	connectrpc.com/connect v1.21.1
	github.com/dusto/sigils v0.0.0
)

require google.golang.org/protobuf v1.36.12 // indirect

replace github.com/dusto/sigils => ../..
