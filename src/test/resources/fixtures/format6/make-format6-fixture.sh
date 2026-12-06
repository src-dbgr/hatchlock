#!/usr/bin/env bash
# Builds the format 6 fixture vaults (see ../README.md) with the jar of this checkout.
#
#   make-format6-fixture.sh <work folder> <jar>
#   e.g. make-format6-fixture.sh /tmp/hatchlock-fixtures target/hatchlock.jar   (after mvn package)
#
# The same vaults and expected values as ../released/make-released-fixtures.sh, made by this
# build, so written in vault format 6: the jar runs with user.home set to a fresh folder below
# <work folder>, every vault is given with --vault, and the input is piped in (the path without
# a console). Master passphrase of both vaults: "fixture master passphrase".
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mkdir -p "$1" && cd "$1" && pwd)"
jar="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
master='fixture master passphrase'
home="$work/home-format6"
rm -rf "$home"
mkdir -p "$home"
out="$here"
rm -f "$out"/*.db "$out"/*.key "$out"/expected.tsv

hatch() {
  JAVA_TOOL_OPTIONS="-Duser.home=$home" java -jar "$jar" "$@" 2> >(grep -v '^Picked up JAVA_TOOL_OPTIONS' >&2)
}
value() {
  grep "^$1: " | tail -1 | sed "s/^$1: *//"
}
record() { # vault site kind value
  [ -n "$4" ] || { echo "no $3 for $2 in $1" >&2; exit 1; }
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(printf '%s' "$4" | base64 | tr -d '\n')" >> "$out/expected.tsv"
}

keyed=(--vault "$out/keyed.db" --keyfile "$out/keyed.key")
plain=(--vault "$out/vault.db")

hatch keyfile new "$out/keyed.key" > /dev/null
printf '%s\n%s\n' "$master" "$master" | hatch init "${keyed[@]}" > /dev/null
token="$(printf '%s\n' "$master" | hatch add mail.example --user me "${keyed[@]}" | value 'Token')"

printf '%s\n%s\n' "$master" "$master" | hatch init "${plain[@]}" > /dev/null
printf '%s\n' "$master" | hatch add github.com --user octo "${plain[@]}" > /dev/null
printf '%s\n' "$master" | hatch rotate github --yes "${plain[@]}" > /dev/null
printf '%s\n' "$master" | hatch add bank.example --user jane --length 20 --classes lud "${plain[@]}" > /dev/null
printf '%s\nsaved password one\nsaved password one\n' "$master" \
  | hatch add library.example --user 1234 --stored "${plain[@]}" > /dev/null
printf '%s\nsaved password two\nsaved password two\n' "$master" | hatch set-password library "${plain[@]}" > /dev/null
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
