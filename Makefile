.PHONY: build test vet race check
build:
	go build -o l9 ./cmd/l9
test:
	go test ./...
vet:
	go vet ./...
race:
	go test -race ./...
check: test vet race build
