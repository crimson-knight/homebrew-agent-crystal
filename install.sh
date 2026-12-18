#!/usr/bin/env bash

set -euo pipefail

readonly AGENT_CRYSTAL_TAP="${AGENT_CRYSTAL_TAP:-crimson-knight/agent-crystal}"
readonly AGENT_CRYSTAL_FORMULA="${AGENT_CRYSTAL_FORMULA:-agent-crystal}"
readonly AGENT_CRYSTAL_FORMULA_PATH="${AGENT_CRYSTAL_FORMULA_PATH:-}"
readonly HOMEBREW_INSTALL_COMMIT="be041513824fd2666a0e93cf5c3b0ca3bb0eb4b6"
readonly HOMEBREW_INSTALL_SHA256="5f333bbe53bc490e51e7ccb1df8779b3dd6ee73a1a7379efda216edb08ccb148"

log() {
  printf '%s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

detect_brew_prefix() {
  if command -v brew >/dev/null 2>&1; then
    brew --prefix
    return 0
  fi

  case "$(uname -s)" in
    Darwin)
      if [[ -x /opt/homebrew/bin/brew ]]; then
        echo /opt/homebrew
      elif [[ -x /usr/local/bin/brew ]]; then
        echo /usr/local
      else
        return 1
      fi
      ;;
    Linux)
      if [[ -x /home/linuxbrew/.linuxbrew/bin/brew ]]; then
        echo /home/linuxbrew/.linuxbrew
      elif [[ -x "${HOME}/.linuxbrew/bin/brew" ]]; then
        echo "${HOME}/.linuxbrew"
      else
        return 1
      fi
      ;;
    *)
      return 1
      ;;
  esac
}

ensure_homebrew() {
  if command -v brew >/dev/null 2>&1; then
    return 0
  fi

  log "Homebrew not found. Installing the checksum-verified official Homebrew bootstrap."
  install_homebrew

  local brew_prefix
  brew_prefix="$(detect_brew_prefix)" || die "Homebrew installation finished, but brew was not found"
  eval "$("${brew_prefix}/bin/brew" shellenv)"
}

install_homebrew() (
  command -v shasum >/dev/null 2>&1 || die "shasum is required to verify the Homebrew bootstrap"
  local bootstrap_file actual_checksum
  bootstrap_file="$(mktemp "${TMPDIR:-/tmp}/agent-crystal-homebrew.XXXXXX")"
  trap 'rm -f -- "$bootstrap_file"' EXIT
  curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 \
    --connect-timeout 15 --max-time 120 --max-filesize 1048576 \
    "https://raw.githubusercontent.com/Homebrew/install/${HOMEBREW_INSTALL_COMMIT}/install.sh" \
    --output "$bootstrap_file"
  actual_checksum="$(shasum -a 256 "$bootstrap_file")"
  [[ "${actual_checksum%% *}" == "$HOMEBREW_INSTALL_SHA256" ]] || die "Homebrew bootstrap checksum differs"
  NONINTERACTIVE=1 /bin/bash "$bootstrap_file"
)

ensure_brew_shellenv() {
  local brew_prefix
  brew_prefix="$(detect_brew_prefix)" || die "Homebrew is required but was not found"
  eval "$("${brew_prefix}/bin/brew" shellenv)"
}

# Homebrew 6 and later load a formula from a non-official tap only after it is
# trusted, so the installer trusts exactly this formula, by its full name,
# before installing it.
qualified_formula() {
  if [[ "${AGENT_CRYSTAL_FORMULA}" == */* ]]; then
    printf '%s\n' "${AGENT_CRYSTAL_FORMULA}"
  else
    printf '%s/%s\n' "${AGENT_CRYSTAL_TAP}" "${AGENT_CRYSTAL_FORMULA}"
  fi
}

# Homebrew names a formula either by its bare name or as user/repository/formula
# with three nonempty parts. Anything else is refused before Homebrew is
# installed or run. AGENT_CRYSTAL_TAP is always tapped and qualifies a bare
# name, so it is held to the same user/repository rules first. A local checkout is registered as AGENT_CRYSTAL_TAP, so its
# formula must come from that tap; another tap's formula would bypass it.
# Homebrew 7.0.20's grammar: a tap component is [\w.-]+ and a formula name is
# [\w+\-.@]+ (tap_constants.rb, package_constants.rb). Letters are spelled out
# so the match is the same in every locale. Homebrew also refuses "." and ".."
# as the user or repository (Tap.with_formula_name in tap.rb).
readonly NAME_LETTERS="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
readonly TAP_COMPONENT_PATTERN="[${NAME_LETTERS}.-]+"
readonly FORMULA_NAME_PATTERN="[${NAME_LETTERS}+.@-]+"

# Homebrew 7.0.20's Tap.fetch drops one leading homebrew- or linuxbrew- from
# the repository and compares tap names without regard to case.
canonical_tap() {
  local user="${1%%/*}" repository="${1#*/}"
  case "${repository}" in
    homebrew-*) repository="${repository#homebrew-}" ;;
    linuxbrew-*) repository="${repository#linuxbrew-}" ;;
  esac
  printf '%s/%s\n' "${user}" "${repository}"
}

same_tap() {
  local left right status
  left="$(canonical_tap "$1")"
  right="$(canonical_tap "$2")"
  shopt -s nocasematch
  [[ "${left}" == "${right}" ]]
  status=$?
  shopt -u nocasematch
  return "${status}"
}

validate_tap() {
  local tap_pattern="^${TAP_COMPONENT_PATTERN}/${TAP_COMPONENT_PATTERN}$"
  [[ "${AGENT_CRYSTAL_TAP}" =~ ${tap_pattern} ]] ||
    die "AGENT_CRYSTAL_TAP ${AGENT_CRYSTAL_TAP} must be user/repository"
  case "${AGENT_CRYSTAL_TAP%%/*}" in .|..) die "AGENT_CRYSTAL_TAP ${AGENT_CRYSTAL_TAP} must not use . or .. as its user or repository" ;; esac
  case "${AGENT_CRYSTAL_TAP#*/}" in .|..) die "AGENT_CRYSTAL_TAP ${AGENT_CRYSTAL_TAP} must not use . or .. as its user or repository" ;; esac
}

validate_formula() {
  local bare_pattern="^${FORMULA_NAME_PATTERN}$"
  local qualified_pattern="^${TAP_COMPONENT_PATTERN}/${TAP_COMPONENT_PATTERN}/${FORMULA_NAME_PATTERN}$"
  if [[ ! "${AGENT_CRYSTAL_FORMULA}" =~ ${bare_pattern} && ! "${AGENT_CRYSTAL_FORMULA}" =~ ${qualified_pattern} ]]; then
    die "AGENT_CRYSTAL_FORMULA ${AGENT_CRYSTAL_FORMULA} must be a formula name or user/repository/formula"
  fi
  if [[ "${AGENT_CRYSTAL_FORMULA}" == */* ]]; then
    local user="${AGENT_CRYSTAL_FORMULA%%/*}" repository
    repository="${AGENT_CRYSTAL_FORMULA#*/}"
    repository="${repository%%/*}"
    case "${user}" in .|..) die "AGENT_CRYSTAL_FORMULA ${AGENT_CRYSTAL_FORMULA} must not use . or .. as its user or repository" ;; esac
    case "${repository}" in .|..) die "AGENT_CRYSTAL_FORMULA ${AGENT_CRYSTAL_FORMULA} must not use . or .. as its user or repository" ;; esac
  fi
  [[ -z "${AGENT_CRYSTAL_FORMULA_PATH}" ]] && return 0
  local formula
  formula="$(qualified_formula)"
  same_tap "${formula%/*}" "${AGENT_CRYSTAL_TAP}" ||
    die "AGENT_CRYSTAL_FORMULA ${formula} is not in tap ${AGENT_CRYSTAL_TAP}, which the local checkout is registered as"
}

# Homebrew 6.0.0 and 6.0.1 refuse `brew trust --formula` for a formula in a
# custom-remote tap; 6.0.2 is the first release that trusts one, so a local
# checkout needs it. Versions are compared as numbers (6.0.10 is newer than 6.0.2).
require_local_tap_trust() {
  local output version_line version_pattern='^Homebrew ([0-9]+)\.([0-9]+)\.([0-9]+)'
  output="$(brew --version)"
  version_line="${output%%$'\n'*}"
  [[ "${version_line}" =~ ${version_pattern} ]] ||
    die "Cannot read the Homebrew version from: ${version_line}"
  local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}"
  if (( 10#${major} < 6 || (10#${major} == 6 && 10#${minor} == 0 && 10#${patch} < 2) )); then
    die "Homebrew ${major}.${minor}.${patch} cannot trust a formula from a local checkout; run brew update to get Homebrew 6.0.2 or later"
  fi
}

install_formula() {
  local formula
  formula="$(qualified_formula)"
  if [[ -n "${AGENT_CRYSTAL_FORMULA_PATH}" ]]; then
    # Newer Homebrew refuses to install a formula from a bare file path
    # ("Homebrew requires formulae to be in a tap"), so register the
    # checkout containing the formula as the tap and install through it.
    require_local_tap_trust
    local tap_dir
    tap_dir="$(cd "$(dirname "${AGENT_CRYSTAL_FORMULA_PATH}")/.." && pwd)"
    log "Registering ${tap_dir} as tap ${AGENT_CRYSTAL_TAP}"
    brew tap --custom-remote "${AGENT_CRYSTAL_TAP}" "${tap_dir}"
    log "Trusting ${formula}"
    brew trust --formula "${formula}"
    log "Installing ${formula} from local tap"
    brew install --build-from-source --formula "${formula}"
    return 0
  fi

  log "Tapping ${AGENT_CRYSTAL_TAP}"
  brew tap "${AGENT_CRYSTAL_TAP}"

  log "Trusting ${formula}"
  brew trust --formula "${formula}"

  log "Installing ${formula}"
  brew install --formula "${formula}"
}

verify_install() {
  command -v acrystal >/dev/null 2>&1 || die "acrystal was not installed on PATH"
  command -v agent-crystal >/dev/null 2>&1 || die "agent-crystal was not installed on PATH"
  command -v crystal-alpha >/dev/null 2>&1 || die "crystal-alpha was not installed on PATH"

  log
  log "Installed successfully:"
  acrystal --version
  agent-crystal --version
  crystal-alpha --version
  [[ "$(crystal-alpha eval 'puts 40 + 2')" == "42" ]] || die "crystal-alpha did not compile and run the verification expression"
}

main() {
  validate_tap
  validate_formula
  ensure_homebrew
  ensure_brew_shellenv
  install_formula
  verify_install
}

main "$@"
