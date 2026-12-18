#!/usr/bin/env bash
# Check syntax of every repository shell script individually according to its shebang.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

checked=0
while IFS= read -r -d '' file; do
  shebang=$(head -n 1 "$file")
  case "$shebang" in
    *zsh*)
      if command -v zsh >/dev/null 2>&1; then
        zsh -n "$file"
        checked=$((checked + 1))
      else
        echo "SKIP [zsh not installed]: $file"
      fi
      ;;
    *bash*)
      bash -n "$file"
      checked=$((checked + 1))
      ;;
    *"/bin/sh"*|*"env sh"*)
      sh -n "$file"
      checked=$((checked + 1))
      ;;
    *)
      bash -n "$file"
      checked=$((checked + 1))
      ;;
  esac
done < <(
  find scripts packaging/openwrt apps/macos \
    -type f \( -name '*.sh' -o -name 'cage-run' -o -name 'cage-tproxy' -o -name 'pre-install' -o -name 'post-install' -o -name 'pre-deinstall' -o -name 'cage.init' \) \
    -print0 | sort -z
)

if (( checked == 0 )); then
  echo 'FAIL: no shell scripts were checked' >&2
  exit 1
fi
echo "OK [shell-syntax] checked $checked scripts"
