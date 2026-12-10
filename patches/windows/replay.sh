#!/usr/bin/env bash
# Replay patches/windows/series onto a pristine baseline and verify the result.
#
# Usage:
#   ./patches/windows/replay.sh <baseline-ref> [workdir]
#
# <baseline-ref> is any commit/tag in this repository that the series is meant
# to apply to (v0.2.4). The patches themselves are excluded from the replay
# tree: a patch cannot patch the file that defines it.
#
# Why this script exists instead of a bare `git am $(cat series)`:
# the series mixes two on-disk formats. Patches 0001-0019 and 0043-0045 are
# `git format-patch` output and carry a `From <sha> Mon Sep 17 00:00:00 2001`
# header, so `git am` accepts them. Patches 0020-0042 were committed as bare
# `diff --git` output (commit d192fa0, "chore(patches): add 0020 to the
# series") and have no mail header, so `git am` stops with
# "Patch format detection failed." They are still valid patches; they just
# need `git apply`. This script picks the right tool per file by inspecting
# the first line, which means the series file needs no change and each patch
# stays a faithful record of what was committed.

set -euo pipefail

repo_root=$(git -C "$(dirname "$0")/../.." rev-parse --show-toplevel)
series="$repo_root/patches/windows/series"

baseline=${1:?usage: replay.sh <baseline-ref> [workdir]}
workdir=${2:-$(mktemp -d /tmp/zta-replay.XXXXXX)}

echo "repo:     $repo_root"
echo "baseline: $baseline"
echo "workdir:  $workdir"

rm -rf "$workdir"
mkdir -p "$workdir"
git -C "$workdir" init -q .
git -C "$workdir" config core.autocrlf false
git -C "$workdir" config user.email replay@localhost
git -C "$workdir" config user.name replay

git -C "$repo_root" archive "$(git -C "$repo_root" rev-parse "$baseline")" \
  | tar -x -C "$workdir"
git -C "$workdir" add -A
git -C "$workdir" commit -qm "baseline $baseline"

applied=0
failed=""
while read -r patch; do
  [ -z "$patch" ] && continue
  case "$patch" in \#*) continue ;; esac

  file="$repo_root/patches/windows/$patch"
  [ -f "$file" ] || { failed="$failed MISSING:$patch"; continue; }

  if head -1 "$file" | grep -q '^From '; then
    if git -C "$workdir" am -q "$file" >/dev/null 2>&1; then
      applied=$((applied + 1))
    else
      failed="$failed am:$patch"
      git -C "$workdir" am --abort >/dev/null 2>&1 || true
    fi
  else
    if git -C "$workdir" apply --index "$file" >/dev/null 2>&1; then
      git -C "$workdir" commit -qm "$patch" --allow-empty
      applied=$((applied + 1))
    else
      failed="$failed apply:$patch"
    fi
  fi
done < "$series"

echo "applied:  $applied"
echo "failed:   [${failed# }]"

if [ -n "$failed" ]; then
  exit 1
fi

# The replay tree cannot contain patches/ (the series would have to patch
# itself), so compare every other path's blob hash against the real HEAD.
git -C "$workdir" ls-tree -r HEAD --format='%(objectname) %(path)' \
  | grep -v ' patches/' | sort -k2 > "$workdir/.replay.hashes"
git -C "$repo_root" ls-tree -r HEAD --format='%(objectname) %(path)' \
  | grep -v ' patches/' | sort -k2 > "$workdir/.real.hashes"

if diff -u "$workdir/.real.hashes" "$workdir/.replay.hashes"; then
  echo "tree:     identical ($(wc -l < "$workdir/.replay.hashes") files)"
else
  echo "tree:     DIFFERS (see above; '-' is HEAD, '+' is replay)"
  exit 1
fi
