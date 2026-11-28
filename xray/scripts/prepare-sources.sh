#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="$ROOT/../build/geosite-local"
mkdir -p "$BUILD"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "==> Downloading original (dartraiden)..."
curl -fsSL \
  "https://raw.githubusercontent.com/dartraiden/no-russia-hosts/master/hosts.txt" \
  -o "$TMP/original.txt"

echo "==> Downloading fork (oklookat)..."
curl -fsSL \
  "https://raw.githubusercontent.com/oklookat/no-russia-hosts/main/hosts.txt" \
  -o "$TMP/fork.txt"

echo "==> Merging domains (union, unique)..."

# Берём только домены (без комментариев и пустых строк)
extract_domains() {
  grep -vE '^\s*(#|$)' "$1" | sed 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]'
}

{
  extract_domains "$TMP/original.txt"
  extract_domains "$TMP/fork.txt"
} | sort -u | awk '{print "domain:" $0}' > "$BUILD/no-russia"

COUNT=$(wc -l < "$BUILD/no-russia")
echo "Merged no-russia domains: $COUNT"