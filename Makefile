# YARA-X ships its C API via Homebrew; CGO needs pkg-config + the dylib on
# the loader path. These exports make `make build/update/scan` self-contained.
BREW    := $(shell brew --prefix)
export PKG_CONFIG_PATH := $(BREW)/lib/pkgconfig:$(PKG_CONFIG_PATH)
export DYLD_LIBRARY_PATH := $(BREW)/lib:$(DYLD_LIBRARY_PATH)

.PHONY: build update scan-clean test vet tidy

build:
	go build -o icsyara ./cmd/icsyara

update: build
	./icsyara update

test:
	go test ./...

vet:
	go vet ./...

tidy:
	go mod tidy
