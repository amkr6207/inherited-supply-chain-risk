#!/usr/bin/env bash
set -euo pipefail
version="v1.1.0"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tools="$root/runs/tools/guac-$version"
mkdir -p "$tools"
download() {
  local name="$1" expected="$2" target="$tools/$1"
  if [[ ! -f "$target" ]] || ! echo "$expected  $target" | sha256sum -c --status; then
    curl --fail --location --retry 3 "https://github.com/guacsec/guac/releases/download/$version/$name" -o "$target"
  fi
  echo "$expected  $target" | sha256sum -c -
}
download guacone-linux-amd64 fb929dfb5a96dc3e5d8c6af52806f565c465662e5de3af42926b886bac1675d2
download guac-demo-compose.yaml 08d94fa12cef454d84e9f3fc5a6e71e4c97377b3dd5df1301cabfefeda0d882a
chmod 755 "$tools/guacone-linux-amd64"
printf 'Installed verified GUAC %s assets in %s\n' "$version" "$tools"
