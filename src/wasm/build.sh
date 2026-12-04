#!/usr/bin/env bash
#
# build.sh — compile the .cute WASM reader (ccreader.js, self-contained).
#
# Emits a single ES-module file with the wasm base64-inlined (SINGLE_FILE),
# so the cloud-rippr web app just `import CCReader from './wasm/ccreader.js'`.
#
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"          # cutecontainer/
OUT="${1:-$HERE/ccreader.js}"

command -v emcc >/dev/null || { echo "emcc not found on PATH" >&2; exit 1; }

# Minimal in-memory read + password-decrypt subset. NO archive.c (popen/7z),
# NO depo.c (pthread/Security/mmap) — the simple depo decrypt is in ccreader.c.
SRCS=(
  "$HERE/ccreader.c"
  "$ROOT/src/container/container.c"
  # press (decompress path + symbols container.c references)
  "$ROOT/src/press/compress.c"
  "$ROOT/src/press/decompress.c"
  "$ROOT/src/press/freq.c"
  "$ROOT/src/press/xxhash32.c"
  "$ROOT/src/press/rans_fallback.c"
  "$ROOT/src/press/match_fallback.c"
  "$ROOT/src/press/memcopy_fallback.c"
  # crypt (aes256 + cutehash for depo KDF; pipe+x25519kem+sha3 for unified enc layer)
  "$ROOT/src/crypt/aes256.c"
  "$ROOT/src/crypt/sha3.c"
  "$ROOT/src/crypt/curve.c"
  "$ROOT/src/crypt/curve_fallback.c"
  "$ROOT/src/crypt/x25519kem.c"
  "$ROOT/src/crypt/pipe.c"
  "$ROOT/src/crypt/cutehash.c"
  "$ROOT/src/crypt/cutehash_fallback.c"
)

EXPORTS='_ccr_open,_ccr_is_locked,_ccr_unlock,_ccr_count,_ccr_name,_ccr_size,_ccr_is_dir,_ccr_extract,_ccr_free,_ccr_close,_malloc,_free'
RT='ccall,cwrap,UTF8ToString,HEAPU8,getValue,setValue'

emcc "${SRCS[@]}" \
  -I"$ROOT/include" \
  -O2 \
  -DCC_ARCH_GENERIC -DCP_ARCH_GENERIC -DCF_ARCH_GENERIC \
  -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=CCReader \
  -sSINGLE_FILE=1 -sENVIRONMENT=web \
  -sALLOW_MEMORY_GROWTH=1 -sFILESYSTEM=0 \
  -sEXPORTED_RUNTIME_METHODS="$RT" \
  -sEXPORTED_FUNCTIONS="$EXPORTS" \
  -o "$OUT"

echo "built: $OUT ($(wc -c < "$OUT") bytes)"
