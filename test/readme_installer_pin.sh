#!/usr/bin/env bash
# Checks that the README's "Checksum-verified installer" block downloads this
# checkout's install.sh: it reads the one pinned URL and SHA-256 from that
# section, downloads the file, verifies the SHA-256, and compares the bytes
# with install.sh (issue #59).
# usage: test/readme_installer_pin.sh [README.md] [install.sh]
set -euo pipefail

readme="${1:-README.md}"
installer="${2:-install.sh}"

pins="$(ruby -e '
  text = File.read(ARGV.fetch(0))
  section = text[/^## Checksum-verified installer\n(.*?)(?=^## |\z)/m, 1] or abort "README has no Checksum-verified installer section"
  urls = section.scan(%r{https://raw\.githubusercontent\.com/crimson-knight/homebrew-agent-crystal/[0-9a-f]{40}/install\.sh}).uniq
  sums = section.scan(/^\s*([0-9a-f]{64}) \\$/).flatten.uniq
  abort "The installer section must pin exactly one installer URL, found #{urls.length}" unless urls.length == 1
  abort "The installer section must pin exactly one SHA-256, found #{sums.length}" unless sums.length == 1
  puts urls.first, sums.first
' "${readme}")"
url="${pins%%$'\n'*}"
sum="${pins#*$'\n'}"
echo "README pins ${url}"
echo "with SHA-256 ${sum}"

download="$(mktemp)"
trap 'rm -f "${download}"' EXIT
curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
  --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
  "${url}" --output "${download}"
printf '%s  %s\n' "${sum}" "${download}" | shasum -a 256 --check
if ! cmp -s "${download}" "${installer}"; then
  echo "error: the README's pinned installer differs from ${installer}; repoint the pin at the commit that last changed it" >&2
  exit 1
fi
echo "The README's pinned installer is this checkout's ${installer}"
