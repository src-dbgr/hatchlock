#!/usr/bin/env bash
# Builds the fixture vaults of released versions (see ../README.md).
#
#   make-released-fixtures.sh <work folder> <version>...
#   e.g. make-released-fixtures.sh /tmp/hatchlock-fixtures 1.0.0 1.4.0
#
# For each version: downloads hatchlock-<version>.jar and SHA256SUMS.txt from the GitHub
# release (GitHub CLI) into <work folder>/jars/<version>, unless they are there already, checks
# that the jar is listed in SHA256SUMS.txt with the right checksum and that it has the
# release workflow's build provenance attestation (gh attestation verify); then runs that jar, with the Java on the PATH (25), to create the
# vaults in <version>/ next to this script, through the input path without a console (stdin),
# and writes <version>/expected.tsv with every password the jar shows afterwards.
# The jar runs with user.home set to a fresh folder below <work folder>, so it never sees
# the real home folder; every vault is given with --vault.
#
# Vaults (master passphrase "fixture master passphrase" for both):
#   keyed.db  with the key file keyed.key: one generated entry (mail.example)
#   vault.db  github.com (generated, rotated once: one previous password), bank.example
#             (generated, 20 characters, lud), library.example (saved password, replaced
#             once: one previous saved password), imported.example (the token of keyed.db's
#             entry, imported: another salt, so its key is derived into the keyring)
# expected.tsv: <vault> <TAB> <site> <TAB> password|previous1|token <TAB> base64(UTF-8 value)
# From 2.0 on (vault format 6, a recovery code is mandatory), hatch init without a terminal needs
# --print-recovery-code, which prints the code alone on standard output: it is kept as
# vault.recovery and keyed.recovery (published test secrets, like the master passphrase).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mkdir -p "$1" && cd "$1" && pwd)"
shift
master='fixture master passphrase'

for version in "$@"; do
  jars="$work/jars/$version"
  jar="$jars/hatchlock-$version.jar"
  if [ ! -f "$jar" ]; then
    mkdir -p "$jars"
    gh release download "v$version" --repo src-dbgr/hatchlock -p "hatchlock-$version.jar" -p SHA256SUMS.txt -D "$jars"
  fi
  # the jar must be listed in the release's checksums (shasum --ignore-missing alone passes
  # if it is not) and carry the release workflow's build provenance attestation
  grep -Eq "^[0-9a-f]{64}  hatchlock-$version\\.jar\$" "$jars/SHA256SUMS.txt" \
    || { echo "hatchlock-$version.jar is not in the release's SHA256SUMS.txt" >&2; exit 1; }
  (cd "$jars" && shasum -a 256 -c SHA256SUMS.txt --ignore-missing > /dev/null)
  gh attestation verify "$jar" --repo src-dbgr/hatchlock \
    --signer-workflow src-dbgr/hatchlock/.github/workflows/release.yml > /dev/null

  home="$work/home-$version"
  rm -rf "$home"
  mkdir -p "$home"
  out="$here/$version"
  rm -rf "$out"
  mkdir -p "$out"

  # the jar in a throwaway home; its own output only (the JVM notes the option on stderr)
  hatch() {
    JAVA_TOOL_OPTIONS="-Duser.home=$home" java -jar "$jar" "$@" 2> >(grep -v '^Picked up JAVA_TOOL_OPTIONS' >&2)
  }
  # the value after "<label>: " on the last line that has it
  value() {
    grep "^$1: " | tail -1 | sed "s/^$1: *//"
  }
  record() { # vault site kind value
    [ -n "$4" ] || { echo "no $3 for $2 in $1" >&2; exit 1; }
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | base64 | tr -d '\n')" >> "$out/expected.tsv"
  }

  keyed=(--vault "$out/keyed.db" --keyfile "$out/keyed.key")
  plain=(--vault "$out/vault.db")

  # init: up to 1.x without more; from 2.0 on with the recovery code, kept as <vault>.recovery
  init() { # vault-name options...
    local name="$1"
    shift
    if [ "${version%%.*}" -ge 2 ]; then
      printf '%s\n%s\n' "$master" "$master" | hatch init --print-recovery-code "$@" > "$out/$name.recovery"
      [ -s "$out/$name.recovery" ] || { echo "no recovery code for $name" >&2; exit 1; }
    else
      printf '%s\n%s\n' "$master" "$master" | hatch init "$@" > /dev/null
    fi
  }

  hatch keyfile new "$out/keyed.key" > /dev/null
  init keyed "${keyed[@]}"
  token="$(printf '%s\n' "$master" | hatch add mail.example --user me "${keyed[@]}" | value 'Token')"

  init vault "${plain[@]}"
  printf '%s\n' "$master" | hatch add github.com --user octo "${plain[@]}" > /dev/null
  printf '%s\n' "$master" | hatch rotate github --yes "${plain[@]}" > /dev/null
  printf '%s\n' "$master" | hatch add bank.example --user jane --length 20 --classes lud "${plain[@]}" > /dev/null
  printf '%s\nsaved password one\nsaved password one\n' "$master" \
    | hatch add library.example --user 1234 --stored "${plain[@]}" > /dev/null
  printf '%s\nsaved password two\nsaved password two\n' "$master" | hatch set-password library "${plain[@]}" > /dev/null
  # a token of another vault: another salt, so the import needs the master passphrase
  printf '%s\n%s\n' "$master" "$master" | hatch import imported.example "$token" --user importer "${plain[@]}" > /dev/null

  record keyed mail.example token "$token"
  record keyed mail.example password "$(printf '%s\n' "$master" | hatch get mail --show "${keyed[@]}" | value 'Password')"
  for site in github.com bank.example library.example imported.example; do
    record vault "$site" password "$(printf '%s\n' "$master" | hatch get "$site" --show "${plain[@]}" | value 'Password')"
  done
  for site in github.com library.example; do
    record vault "$site" previous1 "$(printf '%s\n' "$master" | hatch get "$site" --show --previous 1 "${plain[@]}" \
      | value 'Previous password 1')"
  done
  record vault imported.example token "$token"

  rm -f "$out"/*.lock "$out"/*-journal
  rm -rf "$home"
  echo "made $out ($(ls "$out" | tr '\n' ' '))"
done
