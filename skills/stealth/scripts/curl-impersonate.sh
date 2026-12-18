#!/usr/bin/env bash
# curl-impersonate wrapper: use a browser-matched TLS/HTTP2 fingerprint for
# probes when a plain curl/Go client would be JA3-flagged.
#
# Usage: curl-impersonate.sh [chrome|firefox|safari] [curl args...]
# Falls back to the stock curl binary with a warning when no impersonating
# build is installed (the request works but the TLS fingerprint stays curl's).
set -euo pipefail
profile="${1:-chrome}"
shift || true
case "$profile" in
  chrome)  candidates=(curl_chrome131 curl_chrome124 curl-impersonate-chrome) ;;
  firefox) candidates=(curl_firefox133 curl_firefox120 curl-impersonate-firefox) ;;
  safari)  candidates=(curl_safari18 curl_safari17 curl-impersonate-safari) ;;
  *) echo "unknown profile: $profile (chrome|firefox|safari)" >&2; exit 2 ;;
esac
for c in "${candidates[@]}"; do
  if command -v "$c" >/dev/null 2>&1; then
    exec "$c" "$@"
  fi
done
for c in curl-impersonate curl-impersonate-ff; do
  if command -v "$c" >/dev/null 2>&1; then
    exec "$c" --impersonate "$profile" "$@"
  fi
done
echo "[stealth] curl-impersonate not installed; falling back to stock curl (curl TLS fingerprint)" >&2
exec curl "$@"
