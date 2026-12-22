APP := modelrouter
GOFLAGS := -trimpath
LDFLAGS := -s -w

.PHONY: build amd64 armv7 arm64 test run clean
build: ## native static binary
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP) .
amd64: ## 64-bit Linux x86-64 cross-compile
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP)-linux-amd64 .
armv7: ## 32-bit Linux ARMv7 cross-compile
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP)-linux-armv7 .
arm64: ## 64-bit Linux ARM64 cross-compile
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP)-linux-arm64 .
test:
	go test ./...
run:
	go run .
clean:
	rm -f $(APP) $(APP)-linux-amd64 $(APP)-linux-armv7 $(APP)-linux-arm64
