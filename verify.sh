#!/bin/sh
# Verify that a Boxed web site serves exactly the signed, published files.
# Usage: sh verify.sh [--site URL] [--tag TAG] [--signers FILE] [--manifest-url URL] [--sig-url URL]
# Needs: curl, shasum or sha256sum, ssh-keygen. Exit 0 = all match, 1 = differences, 3 = bad signature, 2 = other error.
set -u
SITE=https://boxed.one TAG= MURL= SURL=
HERE=$(cd "$(dirname "$0")" && pwd)
SIGNERS=$HERE/allowed_signers
REPO=${BOXED_PUBLIC_REPO:-https://github.com/boxed-one/boxed-web-crypto}
die() { echo "$1" >&2; exit "${2:-2}"; }
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "missing value for $1"
  case $1 in
    --site) SITE=$2 ;; --tag) TAG=$2 ;; --signers) SIGNERS=$2 ;;
    --manifest-url) MURL=$2 ;; --sig-url) SURL=$2 ;;
    *) die "unknown option $1" ;;
  esac
  shift 2
done
SITE=${SITE%/}
W=$(mktemp -d) || die "no temp dir"
trap 'rm -rf "$W"' EXIT
get() { curl -fsS --max-time 30 -o "$2" "$1"; }
# Release files may redirect (GitHub sends downloads to its file host); they are checked by signature, so following is safe.
getrel() { curl -fsSL --max-redirs 5 --max-time 30 -o "$2" "$1"; }
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'; }

if [ -z "$TAG" ]; then
  get "$SITE/version.json" "$W/v.json" || die "cannot read $SITE/version.json"
  TAG=$(sed -n 's/.*"tag" *: *"\([^"]*\)".*/\1/p' "$W/v.json" | head -n 1)
  [ -n "$TAG" ] || die "no tag in version.json"
fi
[ -n "$MURL" ] || MURL=$REPO/releases/download/$TAG/manifest.txt
[ -n "$SURL" ] || SURL=$MURL.sig
getrel "$MURL" "$W/manifest.txt" || die "cannot fetch manifest $MURL"
getrel "$SURL" "$W/manifest.txt.sig" || die "cannot fetch signature $SURL"

# Signature first: nothing from the site is requested unless the manifest is signed by the release key.
ssh-keygen -Y verify -f "$SIGNERS" -I releases@boxed.one -n boxed-web-release \
  -s "$W/manifest.txt.sig" < "$W/manifest.txt" >/dev/null 2>&1 || die "SIGNATURE INVALID" 3
[ "$(head -n 1 "$W/manifest.txt")" = "boxed-web-manifest-v1 $TAG" ] || die "manifest header does not match tag $TAG" 2
echo "signature ok for $TAG"

tail -n +2 "$W/manifest.txt" > "$W/entries"
n=0 bad=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  want=${line%%  *} path=${line#*  }
  n=$((n + 1))
  got=
  if get "$SITE$path" "$W/f" 2>/dev/null; then
    case $path in
      /|*.php) # per-request values (CSP nonce, CSRF token) are masked, exactly like the release tool
        sed -e 's|nonce="[A-Za-z0-9+/=][A-Za-z0-9+/=]*"|nonce="N"|g' \
            -e 's|\(name="csrf_token" value=\)"[^"]*"|\1"C"|g' \
            -e 's|\(data-csrf=\)"[^"]*"|\1"C"|g' "$W/f" > "$W/g" && mv "$W/g" "$W/f" ;;
    esac
    got=$(sha "$W/f")
  fi
  if [ "$got" = "$want" ]; then echo "ok $path"; else echo "DIFF $path"; bad=$((bad + 1)); fi
done < "$W/entries"

if [ "$bad" -eq 0 ] && [ "$n" -gt 0 ]; then echo "OK $n/$n match $TAG"; exit 0; fi
echo "FAILED $bad/$n $TAG"; exit 1
