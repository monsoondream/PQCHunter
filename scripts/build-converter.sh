#!/bin/sh
# Builds the nmap-to-cbom converter for one target, checks its size, converts the nmap 7.94
# sample and compares it byte for byte with its golden CBOM, then packs it.
#
# Usage: scripts/build-converter.sh <target> <version> <out-dir> [budget in bytes]
#   e.g. scripts/build-converter.sh x86_64-unknown-linux-musl 1.0.0 dist
#
# The size budget of x86_64-unknown-linux-musl is set here (MUSL_BUDGET); other targets have none
# unless one is given. The version must be the one in converters/nmap/Cargo.toml: the binary is
# checked to name it.
#
# Output in out-dir:
#   nmap-to-cbom-v<version>-<target>.tar.gz         nmap-to-cbom (.exe on Windows), nmap-to-cbom.md, LICENSE, NOTICE
#   nmap-to-cbom-v<version>-<target>.tar.gz.sha256  checksum line that `sha256sum -c` accepts
#
# Needs Rust with the target added (rustup target add <target>).
set -eu

MUSL_BUDGET=524288

usage() {
    echo "usage: build-converter.sh <target> <version> <out-dir> [budget in bytes]" >&2
    exit 2
}
if [ $# -lt 3 ] || [ $# -gt 4 ]; then usage; fi
TARGET=$1
VERSION=$2
OUT=$3
case $TARGET in
    x86_64-unknown-linux-musl) BUDGET=${4:-$MUSL_BUDGET} ;;
    *) BUDGET=${4:-} ;;
esac
case $TARGET in
    *windows*) EXE=.exe ;;
    *) EXE= ;;
esac

cd "$(dirname "$0")/.."

die() {
    echo "build-converter: $*" >&2
    exit 1
}

# Adds a line to the GitHub step summary when there is one.
summary() {
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "- $1" >> "$GITHUB_STEP_SUMMARY"
    fi
}

# "<hash>  <file>", the line `sha256sum -c` reads (macOS has shasum instead of sha256sum).
sha256() {
    if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi
}

cargo build --release --locked --manifest-path converters/nmap/Cargo.toml --target "$TARGET"
bin="converters/nmap/target/$TARGET/release/nmap-to-cbom$EXE"

if [ -n "$BUDGET" ]; then
    scripts/size-check.sh "$bin" "$BUDGET"
else
    line="$bin: $(wc -c < "$bin" | tr -d ' ') bytes (no budget)"
    echo "$line"
    summary "$line"
fi

name="nmap-to-cbom-v$VERSION-$TARGET"
mkdir -p "$OUT"
# A hidden folder, so it never matches the nmap-to-cbom-* archives; removed however the script ends.
stage="$OUT/.stage-$TARGET"
rm -rf "$stage"
mkdir "$stage"
trap 'rm -rf "$stage"' EXIT

# The 7.94 sample must give its golden CBOM byte for byte; the golden file names the tool
# version "test", the binary names its own.
[ "$("$bin" --version)" = "nmap-to-cbom $VERSION" ] || die "the binary does not name version $VERSION"
"$bin" -o "$stage/smoke.cbom.json" converters/nmap/tests/data/ubuntu-nmap7.94.xml
sed "s/\"version\": \"test\"/\"version\": \"$VERSION\"/" converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json |
    cmp - "$stage/smoke.cbom.json" || die "the smoke conversion differs from its golden CBOM"
rm "$stage/smoke.cbom.json"
echo "smoke conversion: ok"

cp "$bin" "$stage/nmap-to-cbom$EXE"
cp converters/nmap/README.md "$stage/nmap-to-cbom.md"
cp LICENSE NOTICE "$stage/"
tar -C "$stage" -czf "$OUT/$name.tar.gz" "nmap-to-cbom$EXE" nmap-to-cbom.md LICENSE NOTICE
(cd "$OUT" && sha256 "$name.tar.gz" > "$name.tar.gz.sha256")
echo "packed: $OUT/$name.tar.gz"
