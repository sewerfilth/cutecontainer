# CuteContainer — Claude Instructions

## What this is

MoeNix's archive and immutable bundle format. A `.cute` file is a content-addressed container
(magic `CUTE`, SHA3-256 verified, no compression at format layer). Used for:

- **App distribution** — `.moeapp` directory bundles pack into `CC_TYPE_APP` containers
- **System updates** — update deltas ship as `.cute` payloads (Plan 10)
- **Game asset volumes** — on-demand per-asset loading with per-entry compression flags
- **Encrypted containers** — ML-KEM-768 (Kyber) + AES-256-GCM for secure bundles

Transport compression is a separate concern: `.cute` → `.cute.zst` (zstd) for netboot serving.

Build output: `libcutecontainer.a` (static) + `libcutecontainer.so.1` + CLI tools. CMake-based.

## File format (v5, current)

**Header (64 bytes):**
```
[4]  magic: "CUTE"
[1]  version: 0x05 (current)
[1]  type: cc_content_type (see below)
[2]  layer_flags: 0x0001=compressed, 0x0002=encrypted (combinable)
[8]  payload_size: uint64 — byte count of compressed/encrypted payload
[8]  original_size: uint64 — uncompressed size
[4]  meta_size: uint32 — metadata section size
[32] content_hash: SHA3-256 of original payload (cleartext)
[4]  reserved
```

**On-disk layout:**
```
[64-byte header][meta section][payload][WAL trailer (optional, appended at EOF)]
```

**Content types (`type` field):**
```
0x01  CC_TYPE_RAW     Uncompressed
0x02  CC_TYPE_PRESS   Compressed (rANS + LZ, built-in press module)
0x03  CC_TYPE_CRYPT   Encrypted (legacy; use DEPO for new work)
0x04  CC_TYPE_FILM    Spectral image codec
0x05  CC_TYPE_DEPO    Encrypted container (ML-KEM-768 + AES-256-GCM)
0x06  CC_TYPE_APP     Runnable app bundle (.moeapp)
```

**Compression (PRESS module):**
256 KB blocks, 64 KB LZ window, 4-byte min match. Entropy: 4-way interleaved rANS. Block magic
`"PRSS"`, version 0x02 (reads legacy 0x01).

**Encryption (DEPO module):**
ML-KEM-768 (Kyber) public key (1184 B) / secret key (2400 B). Session symmetric layer:
AES-256-GCM. Optional: temporal locks, fuse-limited decryption (N max decrypts), TOTP 2FA.

**WAL trailer (appended at EOF):**
```
[4] magic "WALR" | [4] wal_size | [4] entry_count | [4] flags
[entry_count × 128 bytes]   WAL entries (see wal.h for layout)
[64 bytes]                  cc_wal_summary (latest state snapshot)
[4] magic "WALR" (footer) | [4] wal_size (footer)
```
WAL metadata reads are ~3.6 ns vs. ~712 µs for a full container open — the WAL summary
exists solely to avoid opening the payload for metadata queries.

## Core rules

1. **No external deps for the core format.** SHA3-256 is built-in. LZ/rANS compression is
   built-in. Architecture-specific ASM optimizations (aarch64, x86_64) are in-tree. No zlib,
   no libarchive, no OpenSSL.

2. **Always verify before extracting.** Call `cc_container_verify()` immediately after
   `cc_container_open_file()`. Never extract from an unverified container. The initramfs
   extraction path always verifies.

3. **No path traversal.** The packer rejects paths with `..` or leading `/`. The unpacker
   independently rejects them. Do not relax this check.

4. **Version is not a feature flag.** Bump `version` in the header for layout changes.
   `cc_container_open` rejects unknown versions. Do not use `layer_flags` or `reserved` for
   private extensions without bumping the version.

5. **Pin in MoeNix versions.env.** `libcutecontainer.a` is called from
   `moenix/build/initramfs.sh`. Format changes require simultaneous updates to the MoeNix
   build scripts and any host-side `cute-pack`/`cute-unpack` installations.

6. **Metal/OpenCL codecs are build-host only.** The spectral film codec (`CC_TYPE_FILM`)
   uses Metal on macOS. Film encode/decode must not run inside the initramfs.

## Core container API

```c
/* include/cutecontainer/container.h */

cc_container *cc_container_create(cc_content_type type);
cc_container *cc_container_open(const uint8_t *data, size_t data_len);
cc_container *cc_container_open_file(const char *path);

void cc_container_set_payload(cc_container *c, const void *data, size_t size);
void cc_container_set_layers(cc_container *c, uint16_t layer_flags);
void cc_container_set_compress_level(cc_container *c, int level); /* 1–9 */
void cc_container_set_encrypt_key(cc_container *c, const uint8_t pk[1184]);
void cc_container_set_decrypt_key(cc_container *c, const uint8_t sk[2400]);

int  cc_container_write(cc_container *c, uint8_t **out, size_t *out_len);
int  cc_container_write_file(cc_container *c, const char *path);
int  cc_container_verify(cc_container *c);    /* always call before reading */

const void *cc_container_payload(const cc_container *c, size_t *payload_size);
uint64_t    cc_container_original_size(const cc_container *c);
void        cc_container_destroy(cc_container *c);
```

**WAL fast-path:**
```c
/* include/cutecontainer/wal.h */
cc_wal          *cc_wal_open(const uint8_t *data, size_t data_len);
cc_content_type  cc_wal_content_type(const cc_wal *w);   /* ~3.6 ns */
uint64_t         cc_wal_original_size(const cc_wal *w);  /* ~3.6 ns */
```

**Volume (asset packing):**
```c
/* include/cutecontainer/volume.h */
cc_vol_builder *cc_vol_builder_create(const char *out_path);
int  cc_vol_builder_add_file(cc_vol_builder *b, const char *asset_path,
                             const char *disk_path, uint32_t flags);
int  cc_vol_builder_finish(cc_vol_builder *b);

cc_volume *cc_vol_mount(const char *path);
void      *cc_vol_load(cc_volume *vol, const char *path, size_t *out_len);
int        cc_vol_exec(cc_volume *vol);               /* for CC_TYPE_APP bundles */
```

**Multi-format archive (zip/tar/7z interop):**
```c
/* include/cutecontainer/archive.h */
cc_archive *cc_archive_open(const char *path);
int  cc_archive_count(const cc_archive *a);
void *cc_archive_extract(cc_archive *a, int index, size_t *out_len);
```

## CLI tools

```sh
cutecontainer compress [-l 1-9] <file>        # press compression
cutecontainer decompress <file.cute>           # decompress
cutecontainer lock <file>                     # encrypt (DEPO, password)
cutecontainer unlock <file.cute>              # decrypt
cutecontainer info <file.cute>                # JSON metadata (no payload open)
cutecontainer modules                         # list loaded codecs
cutecontainer archive list <path>             # multi-format list
cutecontainer archive extract <path> -o <dir>
cute-pack   <dest.cute> <src-dir>             # pack directory tree (simplified)
cute-unpack <src.cute>  <dest-dir>            # extract + verify
cute-inspect <src.cute>                       # list entries + SHA3 + size
```

## Build

```sh
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j $(nproc)
ctest --output-on-failure
```

Link: `cc -o myapp myapp.c -Iinclude -Lbuild -lcutecontainer -ldl -lpthread`

On macOS, CMake automatically links: `Security`, `Metal`, `AVFoundation`, `VideoToolbox`, `OpenCL`.

## MoeNix integration

- `build/initramfs.sh` — calls `cute-pack` to snapshot the rootfs; `cute-unpack` runs inside
  the initramfs to apply system updates
- `.moeapp` bundles — packed as `CC_TYPE_APP` volumes; `cc_vol_exec()` launches the app
- Update pipeline — WAL trailer allows O(1) metadata reads without decompressing the payload
- Netboot serving — `.cute` → `.cute.zst` (zstd) for iPXE delivery; format has no built-in
  compression so the transport layer handles it

## Repo layout

- `include/cutecontainer/` — public C headers (`container.h`, `wal.h`, `volume.h`, `press.h`,
  `depo.h`, `archive.h`, `wrap.h`, `sdk.h`)
- `src/container/container.c` — binary header encode/decode
- `src/press/` — rANS + LZ compression
- `src/crypt/` — ML-KEM-768 + AES-256-GCM encryption
- `src/wal/` — write-ahead log (O(1) metadata trailer)
- `src/volume/` — asset volume packing + on-demand loading
- `tools/` — `cute-pack`, `cute-unpack`, `cute-inspect`, `cutecontainer-cli`
- `CMakeLists.txt` — primary build (CMake 3.16+)
- `cc-README.md` — quick reference
