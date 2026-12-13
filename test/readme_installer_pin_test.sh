#!/usr/bin/env bash
# Offline cases for test/readme_installer_pin.sh. A fake curl on PATH serves a
# chosen file for the one https URL it is given (and fails like curl when it
# gets none), so the README block runs as written without the network.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
checker="${root}/test/readme_installer_pin.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/bin"
cat > "${work}/bin/curl" <<'CURL'
#!/usr/bin/env bash
output="" urls=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      if [[ $# -lt 2 ]]; then echo "curl: option --output: requires parameter" >&2; exit 2; fi
      output="$2"; shift 2 ;;
    https://*) urls=$((urls + 1)); shift ;;
    *) shift ;;
  esac
done
if [[ "${urls}" -ne 1 ]]; then echo "curl: no URL specified" >&2; exit 2; fi
cp "${FAKE_CURL_SOURCE}" "${output}"
CURL
chmod +x "${work}/bin/curl"

sum="$(shasum -a 256 "${root}/install.sh" | cut -d' ' -f1)"
grep -q "^  ${sum} \\\\$" "${root}/README.md" || { echo "README does not pin install.sh's current SHA-256 ${sum}"; exit 1; }
printf '# an older installer\n' | cat "${root}/install.sh" - > "${work}/stale-install.sh"
stale_sum="$(shasum -a 256 "${work}/stale-install.sh" | cut -d' ' -f1)"
wrong_sum="${sum:0:63}$([[ "${sum:63}" == 0 ]] && echo 1 || echo 0)"
failures=0
cases=0

# readme_with NAME FROM TO: the README with FROM replaced by TO (FROM must occur once).
readme_with() {
  ruby -e '
    text = File.read(ARGV[0])
    abort "#{ARGV[1].inspect} must occur exactly once" unless text.scan(ARGV[1]).length == 1
    File.write(ARGV[3], text.sub(ARGV[1]) { ARGV[2] })
  ' "${root}/README.md" "$2" "$3" "${work}/$1.md"
}

# check NAME SERVED_FILE EXPECTED_EXIT_STATUS EXPECTED_LAST_LINE
check() {
  cases=$((cases + 1))
  local output status=0
  output="$(PATH="${work}/bin:${PATH}" FAKE_CURL_SOURCE="$2" bash "${checker}" "${work}/$1.md" "${root}/install.sh" 2>&1)" || status=$?
  local last="${output##*$'\n'}"
  if [[ "${status}" -eq "$3" && "${last}" == "$4" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: expected exit $3 ending \"$4\", got exit ${status}: ${output}"
    failures=$((failures + 1))
  fi
}

cp "${root}/README.md" "${work}/readme.md"
check readme "${root}/install.sh" 0 "The README's pinned installer downloads, passes its SHA-256 check, and is this checkout's install.sh"

readme_with stale "  ${sum} \\" "  ${stale_sum} \\"
check stale "${work}/stale-install.sh" 1 "error: the README pinned installer differs from install.sh; repoint the pin at the commit that last changed it"

readme_with wrong_digest "  ${sum} \\" "  ${wrong_sum} \\"
check wrong_digest "${root}/install.sh" 1 "shasum: WARNING: 1 computed checksum did NOT match"

url_line="$(grep -E '^  https://raw\.githubusercontent\.com/crimson-knight/homebrew-agent-crystal/[0-9a-f]{40}/install\.sh \\$' "${root}/README.md")"
readme_with commented_url "${url_line}" "  # ${url_line# }"
check commented_url "${root}/install.sh" 2 "curl: no URL specified"

readme_with output_missing "  --output install-agent-crystal.sh" "  --output"
check output_missing "${root}/install.sh" 2 "curl: option --output: requires parameter"

readme_with no_run_line "AGENT_CRYSTAL_FORMULA=crimson-knight/agent-crystal/agent-crystal bash install-agent-crystal.sh" "bash install-agent-crystal.sh"
check no_run_line "${root}/install.sh" 1 "error: the installer block must run the downloaded installer exactly once as: AGENT_CRYSTAL_FORMULA=crimson-knight/agent-crystal/agent-crystal bash install-agent-crystal.sh"

run_line="AGENT_CRYSTAL_FORMULA=crimson-knight/agent-crystal/agent-crystal bash install-agent-crystal.sh"
readme_with duplicate_run_line "${run_line}" "${run_line}
${run_line}"
check duplicate_run_line "${root}/install.sh" 1 "error: the installer block must run the downloaded installer exactly once as: ${run_line}"

ruby -e '
  text = File.read(ARGV[0])
  run_line = ARGV[1]
  head, tail = text.split("## Checksum-verified installer\n", 2)
  tail = tail.sub(run_line + "\n", "")
  tail = tail.insert(tail.index("printf "), run_line + "\n")
  abort "run line was not moved" unless tail.index(run_line) < tail.index("shasum -a 256 --check")
  File.write(ARGV[2], head + "## Checksum-verified installer\n" + tail)
' "${root}/README.md" "${run_line}" "${work}/run_before_check.md"
check run_before_check "${root}/install.sh" 1 "error: the installer block runs the installer before its SHA-256 check passes"

ruby -e '
  text = File.read(ARGV[0])
  head, tail = text.split("## Checksum-verified installer\n", 2)
  File.write(ARGV[1], head + "## Checksum-verified installer\n" + tail.sub("```bash\n", "```sh\n"))
' "${root}/README.md" "${work}/no_bash_block.md"
check no_bash_block "${root}/install.sh" 1 "error: the Checksum-verified installer section has no bash block"

sed 's/^## Checksum-verified installer$/## Installer/' "${root}/README.md" > "${work}/no_section.md"
check no_section "${root}/install.sh" 1 "error: README has no Checksum-verified installer section"

echo "${cases} cases, ${failures} failed"
[[ "${failures}" -eq 0 ]]
