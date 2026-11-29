#!/bin/sh
# Build build/UserSSHD_<ver>_<arch>.qpkg on Linux/macOS (no QDK needed).
#   ./scripts/build.sh                 # all architectures
#   ./scripts/build.sh x86_64          # just one
set -eu
cd "$(dirname "$0")/.."
VER=$(tr -d '[:space:]' < VERSION)
STAGE=build/qpkg
ARCHS=${*:-x86_64 arm_64 arm-x41}

if [ -z "${SKIP_CHECKS:-}" ]; then
	echo "==> go vet / go test"
	go vet ./...
	GOOS=linux GOARCH=amd64 go vet ./...
	go test ./...
fi

rm -rf "$STAGE"
mkdir -p "$STAGE/shared/web" "$STAGE/icons"
sed "s/@VERSION@/$VER/" packaging/qpkg/qpkg.cfg > "$STAGE/qpkg.cfg"
cp packaging/qpkg/package_routines "$STAGE/"
cp packaging/qpkg/shared/UserSSHD.sh "$STAGE/shared/"
cp packaging/qpkg/shared/web/api.cgi web/index.html web/app.js web/style.css "$STAGE/shared/web/"
go run ./tools/genicons "$STAGE/icons"

for arch in $ARCHS; do
	case $arch in
		x86_64) goarch=amd64 goarm= ;;
		arm_64) goarch=arm64 goarm= ;;
		arm-x41) goarch=arm goarm=7 ;;
		*) echo "unsupported arch $arch" >&2; exit 1 ;;
	esac
	echo "==> go build linux/$goarch for $arch"
	CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOARM=$goarm \
		go build -trimpath -ldflags "-s -w -X main.version=$VER" -o "$STAGE/$arch/bin/usersshd" ./cmd/usersshd
	go run ./tools/qpkg-pack -qpkg-dir "$STAGE" -qinstall packaging/qinstall.sh -out-dir build -arch "$arch"
done
ls -la build/UserSSHD_"$VER"_*.qpkg
