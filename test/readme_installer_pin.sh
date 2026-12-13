#!/usr/bin/env bash
# Checks that the README's "Checksum-verified installer" block downloads this
# checkout's install.sh: it reads the one pinned URL and SHA-256 from that
# section's bash block, downloads the file, verifies the SHA-256, and compares
# the bytes with install.sh (issue #59).
# usage: test/readme_installer_pin.sh [README.md] [install.sh]
#        test/readme_installer_pin.sh --parse README.md   (prints URL and SHA-256 only)
set -euo pipefail

parse() {
  ruby -e '
    text = File.read(ARGV.fetch(0))
    section = text[/^## Checksum-verified installer\n(.*?)(?=^## |\z)/m, 1] or abort "error: README has no Checksum-verified installer section"
    block = section[/^```bash\n(.*?)^```/m, 1] or abort "error: the Checksum-verified installer section has no bash block"
    tokens = block.split(/\s+/).map { |token| token.delete_prefix("\x27").delete_suffix("\x27").delete_prefix("\"").delete_suffix("\"") }
    urls = tokens.select { |token| token.include?("://") }
    abort "error: the installer block must name exactly one URL, found #{urls.length}" unless urls.length == 1
    url_grammar = %r{\Ahttps://raw\.githubusercontent\.com/crimson-knight/homebrew-agent-crystal/[0-9a-f]{40}/install\.sh\z}
    abort "error: the installer URL #{urls.first} must be https://raw.githubusercontent.com/crimson-knight/homebrew-agent-crystal/<40 hex commit>/install.sh" unless urls.first.match?(url_grammar)
    sums = tokens.select { |token| token.match?(/\A[0-9a-fA-F]{32,}\z/) }
    abort "error: the installer block must name exactly one SHA-256, found #{sums.length}" unless sums.length == 1
    abort "error: the installer SHA-256 #{sums.first} must be 64 lowercase hex digits" unless sums.first.match?(/\A[0-9a-f]{64}\z/)
    puts urls.first, sums.first
  ' "$1"
}

if [[ "${1:-}" == "--parse" ]]; then
  parse "${2:?README path required}"
  exit 0
fi

readme="${1:-README.md}"
installer="${2:-install.sh}"
pins="$(parse "${readme}")"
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
