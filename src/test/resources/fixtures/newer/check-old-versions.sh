#!/usr/bin/env bash
# Downgrade check (docs/concepts/unlock-and-recovery.md, sections 15.6 and 15.11): runs the
# released jars against the format 6 fixture (../format6/vault.db), the format 7 fixture
# (../format7/vault.db) and the stand-ins of formats 8 and 9 in this folder and checks that
# every vault file stays byte-identical. Prints a Markdown table of what each version does.
#
#   check-old-versions.sh <work folder> <version>...
#   e.g. check-old-versions.sh /tmp/hatchlock-fixtures 1.0.0 1.4.0
#
# A <version> that is the path of a jar runs that jar instead (the build of this checkout:
# target/hatchlock.jar after mvn package). Jars are taken from
# <work folder>/jars/<version>/hatchlock-<version>.jar (as downloaded by
# ../released/make-released-fixtures.sh), or downloaded there with the GitHub CLI; either way
# checked against SHA256SUMS.txt and the release's build provenance attestation. Each run uses a fresh home folder below <work folder> and a copy of
# the fixture; the master passphrase is piped in on stdin (the input path without a console).
# The web start (hatch --no-browser) is stopped after 10 seconds if it is still running.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mkdir -p "$1" && cd "$1" && pwd)"
shift
master='fixture master passphrase'
commands=("list" "get github --show" "add example.org" "init" "master" "keyfile" "export out.csv.age" "WEB")

echo "| Version | Format | Command | Exit code | First line of the message | File unchanged |"
echo "|---|---|---|---|---|---|"
for version in "$@"; do
  jars="$work/jars/$version"
  jar="$jars/hatchlock-$version.jar"
  shown="$version"
  if [ -f "$version" ]; then # a jar of this checkout, e.g. target/hatchlock.jar
    jar="$(cd "$(dirname "$version")" && pwd)/$(basename "$version")"
    shown="$(java -jar "$jar" --version 2>/dev/null | sed 's/^hatch //') (this build)"
    version="build"
  elif [ ! -f "$jar" ]; then
    mkdir -p "$jars"
    gh release download "v$version" --repo src-dbgr/hatchlock -p "hatchlock-$version.jar" -p SHA256SUMS.txt -D "$jars"
  fi
  if [ "$version" != "build" ]; then
    # the jar must be listed in the release's checksums (shasum --ignore-missing alone passes
    # if it is not) and carry the release workflow's build provenance attestation
    grep -Eq "^[0-9a-f]{64}  hatchlock-$version\\.jar\$" "$jars/SHA256SUMS.txt" \
      || { echo "hatchlock-$version.jar is not in the release's SHA256SUMS.txt" >&2; exit 1; }
    (cd "$jars" && shasum -a 256 -c SHA256SUMS.txt --ignore-missing > /dev/null)
    gh attestation verify "$jar" --repo src-dbgr/hatchlock \
      --signer-workflow src-dbgr/hatchlock/.github/workflows/release.yml > /dev/null
  fi
  for format in 6 7 8 9; do
    for command in "${commands[@]}"; do
      run="$work/run-$version-$format"
      rm -rf "$run"
      mkdir -p "$run/home" "$run/vaults"
      fixture="$here/format$format.db"
      if [ "$format" = 6 ] || [ "$format" = 7 ]; then # the real vaults of formats 6 and 7
        fixture="$here/../format$format/vault.db"
      fi
      cp "$fixture" "$run/vaults/vault.db"
      before="$(shasum -a 256 < "$run/vaults/vault.db")"
      set +e
      if [ "$command" = "WEB" ]; then
        (cd "$run" && JAVA_TOOL_OPTIONS="-Duser.home=$run/home" java -jar "$jar" --no-browser \
          --vault "$run/vaults/vault.db" < /dev/null > "$run/out" 2> "$run/err") &
        pid=$!
        for _ in $(seq 1 20); do
          kill -0 "$pid" 2> /dev/null || break
          sleep 0.5
        done
        if kill -0 "$pid" 2> /dev/null; then
          pkill -P "$pid" 2> /dev/null
          kill "$pid" 2> /dev/null
          wait "$pid" 2> /dev/null
          code="still running after 10 s (stopped)"
        else
          wait "$pid"
          code=$?
        fi
        label="web start (--no-browser)"
      else
        # shellcheck disable=SC2086 # the command is split into words on purpose
        printf '%s\n%s\n%s\n' "$master" "$master" "$master" | (cd "$run" && JAVA_TOOL_OPTIONS="-Duser.home=$run/home" \
          java -jar "$jar" $command --vault "$run/vaults/vault.db" > "$run/out" 2> "$run/err")
        code=$?
        label="$command"
      fi
      set -e
      # the first line of the error output, else of the output (where some messages go)
      error="$( (cat "$run/err" "$run/out") | grep -v -e '^Picked up JAVA_TOOL_OPTIONS' -e '^No console available' \
        -e '^[[:space:]]*$' | head -1 | cut -c1-110 | tr '|' '/' || true)"
      after="$(shasum -a 256 < "$run/vaults/vault.db")"
      same="yes"
      if [ "$before" != "$after" ]; then
        same="**NO**"
      fi
      if [ -e "$run/vaults/vault.db-journal" ] || [ -e "$run/vaults/vault.db-wal" ]; then
        same="$same (journal left)"
      fi
      echo "| $shown | $format | \`$label\` | $code | $error | $same |"
      rm -rf "$run"
    done
  done
done
