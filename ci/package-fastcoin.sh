#!/usr/bin/env bash
set -euo pipefail

build=build/package
mkdir -p packages
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    curl -fsSL -o "$build/vc_redist.x64.exe" https://aka.ms/vs/17/release/vc_redist.x64.exe
    (cd "$build" && cpack -C Release -G 'NSIS;ZIP')
    ;;
  Darwin*)
    echo "Packaging macOS wallet for $(uname -m)"
    (cd "$build" && cpack -C Release -G DragNDrop)
    ;;
  Linux*)
    (cd "$build" && cpack -C Release -G 'TBZ2;DEB')
    ;;
  *) echo "Unsupported packaging OS" >&2; exit 1 ;;
esac

shopt -s nullglob
files=("$build"/nano-node-*)
if ((${#files[@]} == 0)); then echo "No packages produced" >&2; exit 1; fi
for file in "${files[@]}"; do
  [[ -f "$file" ]] || continue
  name="${file##*/}"
  mv "$file" "packages/${name/nano-node-/fastcoin-}"
done
echo "Packages:"
ls -lh packages
