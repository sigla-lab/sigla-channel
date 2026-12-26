# Sourced by the other scripts. Moves to the repository root and puts the
# toolchain pinned in rust-toolchain.toml first in PATH, so that a different
# `cargo` installed on this machine is never the one that runs.
# shellcheck shell=bash

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
# shellcheck disable=SC2034 # used by the scripts that source this file
ROOT=$(pwd -P)

die() {
  echo "error: $*" >&2
  exit 1
}

use_pinned_toolchain() {
  command -v rustup >/dev/null || die "rustup is required: https://rustup.rs"
  local channel component
  channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
  # Set explicitly: it outranks `rustup override` and the caller's environment.
  export RUSTUP_TOOLCHAIN=$channel
  for component in cargo cargo-clippy rustfmt; do
    if ! rustup which "$component" >/dev/null 2>&1; then
      rustup toolchain install "$channel" --profile minimal \
        --component clippy --component rustfmt --no-self-update
      break
    fi
  done
  PATH=$(dirname "$(rustup which cargo)"):$PATH
  export PATH
}
