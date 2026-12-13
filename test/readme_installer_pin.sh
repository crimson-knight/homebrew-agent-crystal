#!/usr/bin/env bash
# Runs the README's "Checksum-verified installer" bash block exactly as written,
# except its last command: instead of running the downloaded installer, it
# requires the downloaded bytes to equal this checkout's install.sh. The
# README's own curl and `shasum -a 256 --check` do the download and the digest
# check, so whatever a reader would run is what is checked (issue #59). A
# shasum wrapper records a passing --check, and the replaced last command
# refuses to go on unless that check already passed, so verification must
# come before the installer would run.
# usage: test/readme_installer_pin.sh [README.md] [install.sh]
set -euo pipefail

readme="$(cd "$(dirname "${1:-README.md}")" && pwd)/$(basename "${1:-README.md}")"
installer="$(cd "$(dirname "${2:-install.sh}")" && pwd)/$(basename "${2:-install.sh}")"
run_line="AGENT_CRYSTAL_FORMULA=crimson-knight/agent-crystal/agent-crystal bash install-agent-crystal.sh"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

ruby -e '
  text = File.read(ARGV.fetch(0))
  section = text[/^## Checksum-verified installer\n(.*?)(?=^## |\z)/m, 1] or abort "error: README has no Checksum-verified installer section"
  block = section[/^```bash\n(.*?)^```/m, 1] or abort "error: the Checksum-verified installer section has no bash block"
  run_line = ARGV.fetch(1)
  count = block.lines.count { |line| line.chomp == run_line }
  abort "error: the installer block must run the downloaded installer exactly once as: #{run_line}" unless count == 1
  verified = %([ -e "$PIN_CHECK_VERIFIED" ] || { echo "error: the installer block runs the installer before its SHA-256 check passes" >&2; exit 1; })
  compare = verified + "\n" + %(cmp -s install-agent-crystal.sh "$PIN_CHECK_INSTALLER" || { echo "error: the README pinned installer differs from install.sh; repoint the pin at the commit that last changed it" >&2; exit 1; })
  File.write(ARGV.fetch(2), block.lines.map { |line| line.chomp == run_line ? compare + "\n" : line }.join)
' "${readme}" "${run_line}" "${work}/block.sh"

real_shasum="$(command -v shasum)"
mkdir "${work}/bin"
cat > "${work}/bin/shasum" <<'SHASUM'
#!/usr/bin/env bash
"${PIN_CHECK_REAL_SHASUM}" "$@" || exit
for argument in "$@"; do
  [[ "${argument}" == "--check" ]] && : > "${PIN_CHECK_VERIFIED}"
done
exit 0
SHASUM
chmod +x "${work}/bin/shasum"

(cd "${work}" && PATH="${work}/bin:${PATH}" PIN_CHECK_REAL_SHASUM="${real_shasum}" \
  PIN_CHECK_VERIFIED="${work}/verified" PIN_CHECK_INSTALLER="${installer}" bash block.sh)
echo "The README's pinned installer downloads, passes its SHA-256 check, and is this checkout's install.sh"
