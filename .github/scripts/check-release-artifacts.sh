#!/usr/bin/env bash
# Copyright 2022-2026 EVERTRUST
# SPDX-License-Identifier: Apache-2.0
#
# Checks a GoReleaser output directory before it is published, since the provider links the private
# github.com/evertrust/trustcore module:
#   1. the trustcore read token is in no file, archives included;
#   2. no Go source file is shipped, and the archives hold only the binary and the legal files;
#   3. each binary links only trustcore packages that the provider imports for its platform.
# Run it from the module root:
#   TRUSTCORE_READ_TOKEN=... .github/scripts/check-release-artifacts.sh dist .
# Without TRUSTCORE_READ_TOKEN the token check is skipped on a workstation and fails in CI.
# Nothing here prints the token: grep -l and -c print file names and counts only.
set -euo pipefail

usage="usage: $0 <dist-dir> <main-package>"
dist=${1:?$usage}
main_pkg=${2:?$usage}
module=github.com/evertrust/trustcore
module_re=${module//./\\.}

errors=0
fail() {
  echo "::error::$*"
  errors=$((errors + 1))
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

is_go_binary() {
  go version -m "$1" > /dev/null 2>&1
}

# Unpack the archives, so that the checks below also see their content.
shopt -s nullglob
archives=("$dist"/*.zip)
shopt -u nullglob
# The ${a[@]+...} form keeps bash 3.2 (macOS) from failing on an empty array under set -u.
for archive in ${archives[@]+"${archives[@]}"}; do
  dest="$work/archives/$(basename "$archive")"
  mkdir -p "$dest"
  unzip -q "$archive" -d "$dest"
  while IFS= read -r entry; do
    case "$entry" in
      LICENSE* | NOTICE* | README* | CHANGELOG*) ;;
      *)
        if ! is_go_binary "$dest/$entry"; then
          fail "$(basename "$archive") holds an unexpected file: $entry"
        fi
        ;;
    esac
  done < <(unzip -Z1 "$archive")
done
echo "Archives checked: ${#archives[@]}"

# 1. The token.
if [ -n "${TRUSTCORE_READ_TOKEN:-}" ]; then
  rc=0
  hits=$(grep -r -a -l -F -- "$TRUSTCORE_READ_TOKEN" "$dist" "$work" 2> /dev/null) || rc=$?
  if [ "$rc" -gt 1 ]; then
    fail "Could not search $dist for the trustcore token (grep exit code $rc)"
  elif [ -n "$hits" ]; then
    fail "The trustcore token is in: $(echo "$hits" | tr '\n' ' ')"
  else
    echo "Token: in no file of $dist or of its archives"
  fi
elif [ -n "${CI:-}" ]; then
  fail "TRUSTCORE_READ_TOKEN is not set: cannot check that the token is not in $dist"
else
  echo "TRUSTCORE_READ_TOKEN is not set: token check skipped (local run)"
fi

# 2. No Go sources.
sources=$(find "$dist" "$work" -type f -name '*.go')
if [ -n "$sources" ]; then
  fail "Go source files are in the release output: $(echo "$sources" | tr '\n' ' ')"
fi

# 3. Linked trustcore packages. With -trimpath the line table names each file of a linked package
# as <module>@<version>/<dir>/<file>.go, even in a binary stripped with -s -w.
binaries=0
while IFS= read -r bin; do
  is_go_binary "$bin" || continue
  binaries=$((binaries + 1))
  settings=$(go version -m "$bin" | awk -F'[\t=]' '$2 == "build" && $3 ~ /^GO(OS|ARCH|ARM)$/ { print $3 "=" $4 }')
  goos=$(sed -n 's/^GOOS=//p' <<< "$settings")
  goarch=$(sed -n 's/^GOARCH=//p' <<< "$settings")
  goarm=$(sed -n 's/^GOARM=//p' <<< "$settings")

  imported=$(env GOOS="$goos" GOARCH="$goarch" ${goarm:+GOARM="$goarm"} CGO_ENABLED=0 \
    go list -deps -f '{{with .Module}}{{if eq .Path "'"$module"'"}}{{$.ImportPath}}{{end}}{{end}}' "$main_pkg" \
    | sort -u)
  linked=$( (grep -aoE "${module_re}@[^/[:space:]]+/[A-Za-z0-9_./-]+\.go" "$bin" || true) \
    | sed -E 's#@[^/]+/#/#; s#/[^/]+\.go$##' | sort -u)

  extra=$(comm -13 <(echo "$imported") <(echo "$linked") | sed '/^$/d')
  if [ -n "$extra" ]; then
    fail "$bin links trustcore packages the provider does not import: $(echo "$extra" | tr '\n' ' ')"
  else
    echo "$goos/$goarch${goarm:+/v$goarm}: $(sed '/^$/d' <<< "$linked" | wc -l | tr -d ' ') trustcore package(s) linked, all imported"
  fi
done < <(find "$dist" -mindepth 2 -type f)

if [ "$binaries" -eq 0 ]; then
  fail "No Go binary found under $dist"
fi

if [ "$errors" -gt 0 ]; then
  echo "$errors problem(s) found in $dist"
  exit 1
fi
echo "Release output in $dist checked: $binaries binaries"
