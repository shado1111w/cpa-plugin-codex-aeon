PLUGIN_NAME := codex-aeon
UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  EXT := dylib
else ifeq ($(OS),Windows_NT)
  EXT := dll
else
  EXT := so
endif

.PHONY: test build clean

test:
	go test -v -race ./...

build:
	mkdir -p dist
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o dist/$(PLUGIN_NAME).$(EXT) ./cmd/codexaeon
	rm -f dist/$(PLUGIN_NAME).h

clean:
	rm -rf dist
