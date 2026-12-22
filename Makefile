.PHONY: build test fmt vet clean

build:
	go build -o bin/septest ./cmd/septest

test:
	go test ./...

fmt:
	gofmt -l -w .

vet:
	go vet ./...

clean:
	rm -rf bin
