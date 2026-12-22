APP := modelrouter
GOFLAGS := -trimpath
LDFLAGS := -s -w

.PHONY: build pi3 pi4 test run clean
build: ## native static binary
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP) .
pi3: ## Raspberry Pi 3 (32-bit, ARMv7)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP)-linux-armv7 .
pi4: ## Raspberry Pi 4/5 (64-bit)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(APP)-linux-arm64 .
test:
	go test ./...
run:
	go run .
clean:
	rm -f $(APP) $(APP)-linux-armv7 $(APP)-linux-arm64
