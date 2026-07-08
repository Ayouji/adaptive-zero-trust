#!/usr/bin/env bash
# Fix UTF-16 / null-byte corrupted text files (common when created on Windows)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

fix_file() {
  local f="$1"
  if [[ ! -f "$f" ]]; then
    return
  fi
  if grep -q $'\x00' "$f" 2>/dev/null; then
    echo "Fixing: $f"
    local tmp="${f}.utf8fix"
    iconv -f UTF-16LE -t UTF-8 "$f" -o "$tmp" 2>/dev/null \
      || iconv -f UTF-16 -t UTF-8 "$f" -o "$tmp"
    mv "$tmp" "$f"
  fi
}

# Project config files that must be UTF-8
FILES=(
  docker-compose.yml
  .env
  .env.example
  Makefile
  services/gateway/nginx.conf
  services/gateway/conf.d/default.conf
  infra/prometheus/prometheus.yml
  infra/postgres/init/01-schema.sql
  policies/aztsl/decision.rego
)

for f in "${FILES[@]}"; do
  fix_file "$f"
done

# Scan remaining text files
while IFS= read -r -d '' f; do
  fix_file "$f"
done < <(find . -type f \
  ! -path './.git/*' \
  \( -name '*.yml' -o -name '*.yaml' -o -name '*.conf' -o -name '*.env*' \
     -o -name '*.json' -o -name '*.rego' -o -name '*.sql' -o -name '*.sh' \
     -o -name '*.py' -o -name 'Makefile' \) -print0 2>/dev/null)

echo "Done. Verify docker-compose:"
if grep -q $'\x00' docker-compose.yml 2>/dev/null; then
  echo "ERROR: docker-compose.yml still has null bytes"
  exit 1
fi
docker compose config -q && echo "docker compose config: OK"
