#!/usr/bin/env bash
# Keep a release build on the official download sources, without shared build caches.
#
#   sources.sh reset   empty the settings that a rented runner adds (writes to $GITHUB_ENV)
#   sources.sh check   fail when a setting is left that changes sources, caches or the compiler
#
# The check prints names only: a value can hold a token.
set -euo pipefail

# Names that the runner, GitHub or the job itself needs. They choose no source and no compiler.
is_expected() {
  case "$1" in
    GITHUB_* | ACTIONS_* | RUNNER_* | HOMEBREW_* | AGENT_* | ImageOS | ImageVersion) return 0 ;;
    CARGO_TERM_COLOR | CARGO_INCREMENTAL | CARGO_HOME | RUSTUP_HOME) return 0 ;;
    # Set by ci.yml, for debug builds.
    CARGO_PROFILE_DEV_DEBUG) return 0 ;;
    PATH | PWD | OLDPWD | HOME | SHLVL | _) return 0 ;;
    *) return 1 ;;
  esac
}

# Names that choose a source, a proxy, a cache, a compiler or its flags.
is_risky_name() {
  local name
  name=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')
  case "$name" in
    *AVREA* | *CACHE* | *MIRROR* | *PROXY* | *REGISTRY* | *INDEX_URL* | *DOWNLOAD*) return 0 ;;
    *CA_CERT* | *CA_BUNDLE* | SSL_CERT_* | *XCCONFIG* | *WRAPPER* | *_REMOTE_*) return 0 ;;
    CARGO_* | RUST* | CC | CXX | CC_* | CXX_* | CFLAGS* | CXXFLAGS* | LDFLAGS* | AR | LD) return 0 ;;
    DYLD_* | LD_PRELOAD | LD_LIBRARY_PATH | MAVEN_OPTS | GRADLE_OPTS | JAVA_TOOL_OPTIONS) return 0 ;;
    PIP_* | UV_* | NPM_CONFIG_* | NODE_OPTIONS | PYTHON* | GIT_CONFIG* | NIX_* | TURBO_* | NX_*) return 0 ;;
    *) return 1 ;;
  esac
}

# A URL in a value also names a source, whatever the variable is called.
is_risky() {
  is_expected "$1" && return 1
  [ "$1=$2" = "PIP_CONFIG_FILE=/dev/null" ] && return 1
  is_risky_name "$1" && return 0
  case "$2" in
    *http://* | *https://* | *[Aa]vrea*) return 0 ;;
    *) return 1 ;;
  esac
}

variable_names() {
  # compgen lists exported names only, one per line, also when a value has line breaks.
  compgen -e | sort
}

risky_variables() {
  local name value
  while IFS= read -r name; do
    value="${!name-}"
    if [ -n "$value" ] && is_risky "$name" "$value"; then
      printf '%s\n' "$name"
    fi
  done < <(variable_names)
}

# Files that cargo, npm, curl, sccache and Gradle or Maven read without being told to. Those of pip
# can belong to the system, so the reset tells pip to read none.
config_files() {
  local file dir
  for file in \
    "${CARGO_HOME:-$HOME/.cargo}/config.toml" "${CARGO_HOME:-$HOME/.cargo}/config" \
    "$HOME/.npmrc" "$HOME/.curlrc" "$HOME/.netrc" "$HOME/.config/curlrc" \
    "$HOME/.m2/settings.xml" "$HOME/.gradle/init.gradle" "$HOME/.gradle/gradle.properties" \
    "$HOME/.config/sccache/config" "$HOME/Library/Application Support/Mozilla.sccache/config"; do
    [ -s "$file" ] && printf '%s\n' "$file"
  done
  # Cargo also reads the folders above the workspace. The one inside belongs to the repository.
  dir=$(dirname "${GITHUB_WORKSPACE:-$PWD}")
  while [ "$dir" != / ] && [ "$dir" != "$HOME" ]; do
    for file in "$dir/.cargo/config.toml" "$dir/.cargo/config"; do
      [ -s "$file" ] && printf '%s\n' "$file"
    done
    dir=$(dirname "$dir")
  done
}

git_redirects() {
  local scope
  for scope in --system --global; do
    git config "$scope" --name-only --get-regexp \
      '^(url\..*\.(insteadof|pushinsteadof)|http\..*proxy|http\.proxy|https\.proxy|http\..*sslcainfo|http\.sslcainfo|core\.gitproxy)$' \
      2>/dev/null | sed "s/^/git $scope /" || true
  done
}

reset() {
  local name file
  printf 'upload-ca=%s\n' "${NODE_EXTRA_CA_CERTS-}" >> "$GITHUB_OUTPUT"
  while IFS= read -r name; do
    echo "emptied: $name"
    printf '%s=\n' "$name" >> "$GITHUB_ENV"
  done < <(risky_variables)
  while IFS= read -r file; do
    echo "moved away: $file"
    mv "$file" "$file.unused"
  done < <(config_files)
  printf 'PIP_CONFIG_FILE=/dev/null\n' >> "$GITHUB_ENV"
}

check() {
  local found
  found=$(
    [ "${PIP_CONFIG_FILE-}" = /dev/null ] || echo "pip reads its configuration files"
    risky_variables | sed 's/^/variable /'
    config_files | sed 's/^/file /'
    git_redirects
  )
  if [ -n "$found" ]; then
    echo "::error::This job builds release files, but these settings can change sources, caches or the compiler:" >&2
    printf '%s\n' "$found" >&2
    exit 1
  fi
  echo "official sources, no shared build cache"
}

case "${1-}" in
  reset | check) "$1" ;;
  *)
    echo "usage: sources.sh reset|check" >&2
    exit 2
    ;;
esac
