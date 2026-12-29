# make build                         programmes sans mise à jour automatique
# make extensions                    reprend la liste à jour de MalExt Sentry
# make icon                          redessine le logo
# make key                           crée la clé de signature (une seule fois)
# make release VERSION=1.0.0 UPDATE_URL=https://…/latest.json

VERSION    ?= 0.1.0
UPDATE_URL ?=
KEY        ?= $(HOME)/.config/netclair/signing.key
WINRES     := github.com/tc-hib/go-winres@v0.3.3

.PHONY: test build extensions icon key release clean

test:
	go vet ./...
	GOOS=windows go vet ./...
	go test ./...

build:
	mkdir -p dist
	cd cmd/netclair && go run $(WINRES) make --arch amd64,arm64 --file-version $(VERSION).0 --product-version $(VERSION).0
	@set -e; key=""; if [ -n "$(UPDATE_URL)" ]; then key=$$(go run ./cmd/netclair-release pubkey -key "$(KEY)"); fi; \
	for arch in amd64 arm64; do \
	  echo "dist/NetClair-windows-$$arch.exe"; \
	  CGO_ENABLED=0 GOOS=windows GOARCH=$$arch go build -trimpath \
	    -ldflags "-X main.version=$(VERSION) -X main.updateURL=$(UPDATE_URL) -X main.publicKey=$$key" \
	    -o dist/NetClair-windows-$$arch.exe ./cmd/netclair; \
	done

extensions:
	@f=$$(mktemp) && trap 'rm -f "$$f"' EXIT && \
	curl -fsSL -o "$$f" https://raw.githubusercontent.com/toborrm9/malicious_extension_sentry/main/malicious_extensions_detailed.csv && \
	go run ./cmd/netclair-release extensions -csv "$$f"

icon:
	cd cmd/netclair/winres && go run icon.go

key:
	go run ./cmd/netclair-release keygen -key "$(KEY)"

release: test
	@test -n "$(UPDATE_URL)" || { echo "UPDATE_URL est obligatoire"; exit 1; }
	$(MAKE) clean build
	go run ./cmd/netclair-release sign -key "$(KEY)" -version $(VERSION) -dist dist

clean:
	rm -rf dist cmd/netclair/rsrc_windows_*.syso
