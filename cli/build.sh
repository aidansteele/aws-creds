#!/bin/bash
# Builds agent-creds.app.
#
# The binary is reproducible: it uses no cgo and no Apple SDK, so anyone with
# the Go toolchain pinned in go.mod gets the same bytes, on any OS. Signing is
# the only step that needs Apple's tools and our identity, and it only adds a
# signature, so `verify` can check a signed app against this source.
#
#   cli/build.sh                build build/agent-creds.app, unsigned
#   cli/build.sh sign           ...then sign it ($IDENTITY, $PROFILE) and register it with LaunchServices
#   cli/build.sh verify APP     check that APP's binary was built from this source
set -euo pipefail
cd "$(dirname "$0")/.."
APP=build/agent-creds.app

# -macsdk: App Attest only reports the app's validation category (which tells
# our signed app from an ad hoc copy) to apps built with the macOS 27 SDK or
# later. Go's linker records an older SDK version unless told otherwise.
build() { CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags=-macsdk=27.0 -o "$1" ./cli; }

case "${1:-}" in
"" | sign)
  rm -rf "$APP" && mkdir -p "$APP/Contents/MacOS"
  build "$APP/Contents/MacOS/agent-creds"
  cp cli/Info.plist "$APP/Contents/"
  shasum -a 256 "$APP/Contents/MacOS/agent-creds"
  if [ "${1:-}" = sign ]; then
    # App Attest only works for an app whose signature, entitlements and
    # embedded provisioning profile agree, and which LaunchServices knows about.
    cp "${PROFILE:?set PROFILE to a provisioning profile for com.awscyy.agentcreds}" "$APP/Contents/embedded.provisionprofile"
    codesign --force --sign "${IDENTITY:?set IDENTITY to a code signing identity}" --options runtime \
      --entitlements cli/agent-creds.entitlements "$APP"
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP"
  fi
  ;;
verify)
  # Replace the signature on the app's binary and on a fresh build (Go's
  # linker signs it ad hoc) with identical ad hoc signatures, then compare.
  # Removing them isn't enough: it leaves __LINKEDIT sized for the old one.
  tmp=$(mktemp -d) && trap 'rm -rf "$tmp"' EXIT
  build "$tmp/ours"
  cp "${2:?usage: cli/build.sh verify APP}/Contents/MacOS/agent-creds" "$tmp/theirs"
  codesign --remove-signature "$tmp/ours" "$tmp/theirs"
  codesign --sign - --identifier agent-creds "$tmp/ours" "$tmp/theirs" 2>/dev/null
  if cmp -s "$tmp/ours" "$tmp/theirs"; then echo "OK: $2 was built from this source"; else echo "MISMATCH" && exit 1; fi
  ;;
*) echo "usage: cli/build.sh [sign | verify APP]" && exit 1 ;;
esac
