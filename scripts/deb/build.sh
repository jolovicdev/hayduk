#!/usr/bin/env bash
set -euo pipefail

# Build Debian/Kali source and binary packages offline from a clean vendored
# .orig.tar.xz tarball. Outputs land in dist/deb/.
#
# Usage:
#   ./scripts/deb/build.sh [--version <upstream-ver>] [--source-only]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/deb}"
OVERRIDE_VERSION=""
SOURCE_ONLY=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            if [[ $# -lt 2 ]]; then
                echo "error: --version requires an argument" >&2
                exit 1
            fi
            OVERRIDE_VERSION="${2#v}"
            shift 2
            ;;
        --source-only)
            SOURCE_ONLY=1
            shift
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

if [[ -n "$OVERRIDE_VERSION" && ! "$OVERRIDE_VERSION" =~ ^[0-9A-Za-z.+~-]+$ ]]; then
    echo "error: invalid version '$OVERRIDE_VERSION' (expected [0-9A-Za-z.+~-]+)" >&2
    exit 1
fi

STAGE_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

cd "$ROOT_DIR"

for cmd in dpkg-parsechangelog dpkg-buildpackage tar go; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required tool '$cmd' not found in PATH" >&2
        exit 1
    fi
done

FULL_VER="$(dpkg-parsechangelog -S Version)"
PKG_NAME="$(dpkg-parsechangelog -S Source)"
if [[ -n "$OVERRIDE_VERSION" ]]; then
    REVISION="${FULL_VER##*-}"
    UPSTREAM_VER="$OVERRIDE_VERSION"
    FULL_VER="${UPSTREAM_VER}-${REVISION}"
else
    UPSTREAM_VER="${FULL_VER%-*}"
fi

SRC_DIR="$STAGE_DIR/${PKG_NAME}-${UPSTREAM_VER}"
ORIG_TARBALL="$STAGE_DIR/${PKG_NAME}_${UPSTREAM_VER}.orig.tar.xz"

echo "==> Staging ${PKG_NAME} ${UPSTREAM_VER} (package ${FULL_VER})"
mkdir -p "$SRC_DIR"

# Copy working tree excluding VCS metadata, local build outputs, node_modules,
# and debian/ (which belongs in .debian.tar.xz, not .orig.tar.xz).
tar -C "$ROOT_DIR" \
    --exclude='.git' \
    --exclude='./bin' \
    --exclude='./dist' \
    --exclude='./ui/dist' \
    --exclude='./ui/node_modules' \
    --exclude='./.cache' \
    --exclude='./.gocache' \
    --exclude='./.wrangler' \
    --exclude='./ui/.claude' \
    --exclude='./debian' \
    --exclude='./vendor' \
    -cf - . | tar -C "$SRC_DIR" -xf -

echo "==> Vendoring Go modules into staged source tree"
(
    cd "$SRC_DIR"
    go mod vendor
)

echo "==> Creating ${PKG_NAME}_${UPSTREAM_VER}.orig.tar.xz"
tar -C "$STAGE_DIR" \
    --sort=name \
    --owner=0 --group=0 --numeric-owner \
    -cJf "$ORIG_TARBALL" "${PKG_NAME}-${UPSTREAM_VER}"

echo "==> Overlaying debian/ packaging directory"
cp -a "$ROOT_DIR/debian" "$SRC_DIR/debian"

if [[ -n "$OVERRIDE_VERSION" ]]; then
    # Stamp the staged changelog header to match the release tag without
    # modifying the git working tree.
    sed -i "1s/^${PKG_NAME} ([^)]*)/${PKG_NAME} (${FULL_VER})/" "$SRC_DIR/debian/changelog"
fi

DPKG_ARGS=(-us -uc)
if [[ "$SOURCE_ONLY" -eq 1 ]]; then
    DPKG_ARGS+=(-S)
fi

# On dev machines using an upstream Go tarball instead of apt's golang-go
# package, allow dpkg-buildpackage to proceed while keeping Build-Depends
# accurate for Debian/Kali sbuild chroots.
if ! dpkg-query -W -f='${Status}\n' golang-go 2>/dev/null | grep -q 'install ok installed'; then
    echo "==> Note: apt package 'golang-go' is not installed; using $(command -v go) ($(go version)) with dpkg-buildpackage -d"
    DPKG_ARGS+=(-d)
fi

# Ensure GOTOOLCHAIN=local resolves to the active Go toolchain (e.g. Go 1.26+)
# even when the system PATH points at an older bootstrap Go binary.
GO_BIN_DIR="$(go env GOROOT)/bin"

echo "==> Building package offline (GOPROXY=off, GOSUMDB=off, GOTOOLCHAIN=local)"
(
    cd "$SRC_DIR"
    env PATH="$GO_BIN_DIR:$PATH" GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local \
        dpkg-buildpackage "${DPKG_ARGS[@]}"
)

mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/${PKG_NAME}_* "$OUT_DIR"/${PKG_NAME}-*
shopt -s nullglob
for f in "$STAGE_DIR"/${PKG_NAME}_* "$STAGE_DIR"/${PKG_NAME}-*; do
    if [[ -f "$f" ]]; then
        cp -v "$f" "$OUT_DIR/"
    fi
done
shopt -u nullglob

CHANGES_FILE="$(find "$OUT_DIR" -maxdepth 1 -name "${PKG_NAME}_${FULL_VER}_*.changes" | head -n1 || true)"
if [[ -n "$CHANGES_FILE" ]] && command -v lintian >/dev/null 2>&1; then
    echo "==> Running lintian on $(basename "$CHANGES_FILE")"
    lintian -EvIL +pedantic "$CHANGES_FILE" || true
fi

echo "==> Artifacts written to $OUT_DIR"
ls -lh "$OUT_DIR"
