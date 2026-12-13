#!/usr/bin/env bash
# Boundary cases for the README installer pin parser (test/readme_installer_pin.sh
# --parse). Each case edits one token of the real README's installer block and
# asserts the parser's exact result. Runs offline.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
parser="${root}/test/readme_installer_pin.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

pins="$(bash "${parser}" --parse "${root}/README.md")"
url="${pins%%$'\n'*}"
sum="${pins#*$'\n'}"
commit="${url#https://raw.githubusercontent.com/crimson-knight/homebrew-agent-crystal/}"
commit="${commit%/install.sh}"
failures=0
cases=0

# variant NAME FROM TO: the README with the first FROM in the installer section replaced by TO.
variant() {
  ruby -e '
    text = File.read(ARGV[0])
    head, tail = text.split("## Checksum-verified installer\n", 2)
    abort "no installer section" unless tail
    abort "variant source not found: #{ARGV[1]}" unless tail.include?(ARGV[1])
    File.write(ARGV[3], head + "## Checksum-verified installer\n" + tail.sub(ARGV[1], ARGV[2]))
  ' "${root}/README.md" "$2" "$3" "${work}/$1.md"
}

expect_accept() {
  cases=$((cases + 1))
  local output
  if output="$(bash "${parser}" --parse "${work}/$1.md" 2>&1)" && [[ "${output}" == "$2" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: expected acceptance with ${2//$'\n'/ }, got: ${output}"
    failures=$((failures + 1))
  fi
}

expect_refuse() {
  cases=$((cases + 1))
  local output
  if output="$(bash "${parser}" --parse "${work}/$1.md" 2>&1)"; then
    echo "FAIL $1: accepted, expected refusal: $2"
    failures=$((failures + 1))
  elif [[ "${output}" == "$2" ]]; then
    echo "ok   $1"
  else
    echo "FAIL $1: expected \"$2\", got \"${output}\""
    failures=$((failures + 1))
  fi
}

prefix="https://raw.githubusercontent.com/crimson-knight/homebrew-agent-crystal"
url_message="must be https://raw.githubusercontent.com/crimson-knight/homebrew-agent-crystal/<40 hex commit>/install.sh"

variant readme "${url}" "${url}"
expect_accept readme "${url}"$'\n'"${sum}"

variant trailing_character "${url}" "${url}x"
expect_refuse trailing_character "error: the installer URL ${url}x ${url_message}"
variant other_file "${url}" "${prefix}/${commit}/install.bash"
expect_refuse other_file "error: the installer URL ${prefix}/${commit}/install.bash ${url_message}"
variant plain_http "${url}" "http${url#https}"
expect_refuse plain_http "error: the installer URL http${url#https} ${url_message}"
variant short_commit "${url}" "${prefix}/${commit:1}/install.sh"
expect_refuse short_commit "error: the installer URL ${prefix}/${commit:1}/install.sh ${url_message}"
variant long_commit "${url}" "${prefix}/${commit}0/install.sh"
expect_refuse long_commit "error: the installer URL ${prefix}/${commit}0/install.sh ${url_message}"
variant second_url "${url} \\" "${url} ${url} \\"
expect_refuse second_url "error: the installer block must name exactly one URL, found 2"

variant short_sum "${sum}" "${sum:1}"
expect_refuse short_sum "error: the installer SHA-256 ${sum:1} must be 64 lowercase hex digits"
variant long_sum "${sum}" "${sum}0"
expect_refuse long_sum "error: the installer SHA-256 ${sum}0 must be 64 lowercase hex digits"
upper="$(printf '%s' "${sum}" | tr 'abcdef' 'ABCDEF')"
variant uppercase_sum "${sum}" "${upper}"
expect_refuse uppercase_sum "error: the installer SHA-256 ${upper} must be 64 lowercase hex digits"
variant second_sum "${sum} \\" "${sum} ${sum} \\"
expect_refuse second_sum "error: the installer block must name exactly one SHA-256, found 2"

sed 's/^## Checksum-verified installer$/## Installer/' "${root}/README.md" > "${work}/no_section.md"
expect_refuse no_section "error: README has no Checksum-verified installer section"

echo "${cases} cases, ${failures} failed"
[[ "${failures}" -eq 0 ]]
