.PHONY: build test vet race check raw
build:
	go build -tags raw -o l9 ./cmd/l9
raw:
	go build -tags raw -o l9_raw ./cmd/l9
test:
	go test ./...
vet:
	go vet ./...
race:
	go test -race ./...
check: test vet race build
