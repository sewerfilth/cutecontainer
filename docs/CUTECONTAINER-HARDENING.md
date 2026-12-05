# cutecontainer — hardening

This describes real breaks found in the crypto layer, and the plan to
close them. It is not a design overview of the whole container format —
see `cc-README.md` and `docs/cutecontainer-system-manual.html` for that.

## 1. Status

In progress. `pompom` v2 (the sibling stream-cipher/vault/chain library)
is finished; this doc starts the equivalent pass over `cutecontainer`.

| break | file | status |
|---|---|---|
| `kyber.c` encaps/decaps do no real encryption | `src/crypt/kyber.c` | built: replaced with `crypt/x25519kem.h`, `pipe.c` moved to format v2 (section 3) |
| `cascade.c` signatures forgeable from the public key alone | `src/crypt/cascade.c` | built: real multi-tree Schnorr signature, `cascade.c`/`token.c` migrated (section 4) |
| `curve.c` / its asm have no test vectors | `src/crypt/curve.c`, `asm/*/crypt/cascade/` | built: `tests/test_curve25519.c`, RFC 7748 §6.1 vectors, both arches (section 2) |
| `aes256.c`'s S-box is a secret-indexed table lookup (cache-timing) | `src/crypt/aes256.c` | diagnosed; fix planned (section 3a) |
| `curve.c`'s X25519 asm only linked `if(APPLE)` — no implementation elsewhere | `CMakeLists.txt`, `src/crypt/curve_fallback.c` (new) | built: portable C fallback (weak symbols), verified in isolation with no asm linked at all (section 3) |
| `curve.c`'s `cc_fe_mul` uses `__uint128_t` — doesn't exist on i686 or any MSVC target | `src/crypt/curve.c` | found via real CI (section 6); not fixed yet, pre-exists on `master`, unrelated to this branch's own changes |

## 2. The two real breaks, as found

**`kyber.c`.** `cc_kyber_encaps` never uses the recipient's public key: it
generates a random 32-byte `m`, sets the 1088-byte ciphertext to `m`
(zero-padded), and derives the shared secret as `SHA3(m || H(pk))`. Since
the ciphertext *is* `m` in the clear, anyone who sees it can compute the
shared secret themselves — no secret key needed. `cc_kyber_decaps`
mirrors this (copies `m` back out of the ciphertext), so round-trips
succeed and the code looks correct in isolation; it provides zero
confidentiality. This is used in exactly one place, `src/crypt/pipe.c`'s
single-recipient `.cute` file encryption (Kyber encaps → SHAKE-256 KDF →
AES-256-GCM) — nothing else in the tree depends on Kyber specifically,
or on NIST FIPS 203 interop.

**`cascade.c`.** `cc_cascade_derive_epoch` computes the per-epoch signing
key (`epoch_key`) from `p1`/`p2` — the cascade's **public**, ratcheted
points — and never touches the secret scalars `s1`/`s2` after the initial
`cc_cascade_plot`. `cc_cascade_verify` recomputes the identical
`epoch_key` from the public key alone. So signing and verifying do the
same computation over the same public inputs: anyone holding only the
public key can derive `epoch_key` and forge a signature. Used by
`src/crypt/token.c`'s `CascadeToken` (a JWT-like signed, time-windowed
token) as its only signature scheme.

**`aes256.c`**, found while scoping the KDF step for section 3: the
comment claims "a constant-time T-table-free approach," but the block
cipher still does `SBOX[temp[i]]` and `SBOX[block[i]]` — a 256-entry table
indexed by a secret byte. That is precisely the AES cache-timing
side-channel (recovering key bytes from which cache lines the lookup
touches), not something a table-free design would still have. Used by
`src/crypt/pipe.c` for the AEAD payload step, after whichever KEM derives
the key.

## 3. Done: dropped Kyber, built an X25519 KEM from what was already here

Kyber's only job here was "encrypt a key to someone's public key" — a
generic KEM slot, not something that specifically needs lattice math. The
old implementation provided no security to lose, so there was no real
downgrade in replacing it; the only thing given up is the (never-actually-
true) post-quantum claim.

`src/crypt/curve.c` already had a full constant-time X25519 implementation
— `cc_scalarmult_base`, `cc_scalarmult` (variable-base: real ECDH),
`cc_scalar_clamp` — used by `cascade.c` but not for encryption. Built:

1. `tests/test_curve25519.c`: known-answer tests against RFC 7748 §6.1's
   Alice/Bob key-exchange vectors. (§5.2's iterated vectors were left out
   — couldn't be independently confirmed byte-for-byte, and a wrong
   "known answer" is worse than none.)
2. `cc_x25519kem_{keygen,encaps,decaps}` (`crypt/x25519kem.h`,
   `src/crypt/x25519kem.c`): an ephemeral keypair per encryption, ECDH
   with the recipient's public key, SHAKE-256 KDF binding the ECDH
   output to both public keys, rejecting a degenerate all-zero ECDH
   result. `pipe.c` moved to `.cute` format version 2: the 1088-byte
   `kyber_ct` header field is now a 32-byte ephemeral public key.
   `cc_kyber_*` and `kyber.h` are removed, not left in place — a KEM that
   never used its keys has nothing worth patching.
3. Found along the way: `curve.c`'s X25519 asm (`cc_fe_add`/`sub`/
   `cswap`/`pack`/`unpack`, `cc_scalarmult{,_base}`, `cc_scalar_clamp`)
   is only linked `if(APPLE)` in `CMakeLists.txt` (Mach-O-specific
   relocations) — every other platform (Linux, Windows/MSVC, wasm) had
   no implementation of those symbols at all. Invisible until something
   actually called in, which the new KEM now does. Added
   `src/crypt/curve_fallback.c`: a portable C implementation (RFC 7748
   §5's reference Montgomery ladder, transcribed directly) as weak
   symbols, so Apple's asm still overrides it where present. Verified in
   isolation — built and run against the RFC vectors and the new KEM/pipe
   tests with *only* this fallback linked, no asm at all, not just as a
   passenger the asm would otherwise mask.

Tests: `tests/test_x25519kem.c`, `tests/test_pipe.c` — check the exact
properties the old `kyber.c` lacked (ciphertext isn't the shared secret,
wrong keys and tampered ciphertexts are rejected, fresh ciphertext/secret
each call). Container/film's `pk[1184]`/`sk[2400]` fields are now
`pk[32]`/`sk[32]` throughout.

## 3a. Plan: reuse cutestack siblings instead of hand-rolling the KDF and cipher

`cutecontainer` is listed in the workspace's `CLAUDE.md` as an
independent base, but `prong` already sets the precedent for a base
library taking *optional*, compile-time, flat `../sibling` dependencies
on already-hardened cutestack code (`WITH_CATIME=1`, `WITH_POMPOM=1`,
`WITH_EMMR=1`), defaulting to zero siblings so the plain build keeps
working. Apply the same pattern here instead of writing new KDF/cipher
code inside `cutecontainer`:

* **KDF, replacing the hand-rolled SHAKE-256 call in `pipe.c`'s
  `derive_key_nonce`.** `pompom`'s BLAKE3 keyed derivation
  (`pompom_b3_derive`/`pompom_b3_keyed`, `pompom/include/pompom/blake3.h`)
  is already exercised by pompom's own BLAKE3 test vectors and used
  throughout its v2 vault/chain code — reuse it for the ECDH-output → AES-
  key-and-nonce step rather than adding a second, untested KDF path.
  `cutecontainer`'s own SHA3/SHAKE stays for content hashing and anything
  CascadeToken needs it for; only this one KDF call moves.
* **Symmetric cipher, replacing `aes256.c`'s payload encryption in
  `pipe.c`.** `emmr-aes` is a side-channel-hardened AES-256 (bitsliced,
  constant-time, higher-order ISW-masked, asm for both arches) built for
  exactly the cache-timing class of bug found in section 2's `aes256.c`.
  Swap the AEAD step in `pipe.c` to it.
* Both land as `CC_WITH_POMPOM` / `CC_WITH_EMMR` CMake options, flat
  `../pompom`, `../emmr-aes` include paths, off by default — mirroring
  `prong`'s `WITH_POMPOM`/`WITH_EMMR`, not a new pattern for this
  workspace. `aes256.c`'s own table-lookup bug (section 2) still gets
  fixed on its own terms for anyone building without `CC_WITH_EMMR`.
* X25519 (ECDH) and the Schnorr signature (section 4) stay
  `cutecontainer`'s own code in `curve.c` — no cutestack sibling has
  asymmetric EC primitives to reuse there.

## 4. Done: a real multi-tree Schnorr signature for cascade.c

`curve.c`'s X25519 is Montgomery-ladder only — correct for the KEM's
ECDH, but structurally unable to do the point *addition* a Schnorr
verification (`s·G =? R + c·Pub`) needs. Built in five parts:

1. **Edwards25519 point arithmetic** (`crypt/ed25519.h`,
   `src/crypt/ed25519.c`): extended coordinates, the unified
   add-2008-hwcd-3 addition/doubling formula, built fresh from `d`,
   the base point, and the group order `L` — all independently
   verified with exact arithmetic (not transcribed from memory) and
   cross-checked against multiple published sources.
2. **Point encode/decode**, including the modular-sqrt recovery of
   `x` from `y` (exponent `(p+3)/8`, with the `sqrt(-1)` correction
   when the first candidate doesn't check out).
3. **A mod-`L` scalar bignum library** (`sc_reduce`, `sc_muladd`):
   binary long division for the reduction, schoolbook 32-bit-limb
   multiply for the product — correctness-over-speed on purpose, no
   Barrett/Montgomery.
4. **Schnorr sign/verify** on top of 1–3. Not RFC 8032 EdDSA: the
   challenge hash is SHA3-256 (already in this tree), not the
   mandated SHA-512 — nothing here needs external Ed25519 interop,
   only a correct, verifiable signature.
5. **A two-layer, lazily-built multi-tree** (`crypt/multitree.h`,
   `src/crypt/multitree.c`) wrapping the Schnorr primitive into an
   epoch-addressed signing key — the actual replacement for
   `cascade.c`'s forgeable point-distortion MAC. A small layer-0 "top"
   tree (`CC_MT_D0=8`, 256 leaves) is built once at keygen; each top
   leaf's Schnorr key link-signs the root of its own layer-1
   "section" tree (`CC_MT_D1=8`, 256 leaves), built lazily the first
   time any epoch in that section is signed. Every leaf's secret is
   re-derived from the master seed plus its `(layer, index)`
   coordinates via a keyed SHAKE-256 PRF — nothing per-leaf is stored.
   Small depths (65536 epochs total) on purpose — "smaller depths
   first, to de-risk" — before committing to the ~4B-epoch parameters
   a single flat tree at that scale would otherwise need ~100GB of
   leaf material (or a full incremental-traversal subsystem) to avoid
   materializing all at once. Scaling up is a `multitree.h` parameter
   change, not a format change.

`cascade.c`/`cascade.h` are now a thin wrapper over `multitree.c`:
`cc_cascade_key`/`pubkey` wrap `cc_mt_key`/`pubkey`, and
`cc_cascade_sign`/`verify` delegate straight through. The old
point-distortion state machine (`cc_cascade_derive_epoch`,
`cc_cascade_advance_from`, `cc_cascade_state`) is gone — the
multi-tree's leaves are directly addressable by epoch, so there's no
replay cost left to amortize via cached incremental state.

`CascadeToken` (`token.h`/`token.c`) moves to wire format v2: the old
format embedded the cascade's two raw public points plus the 64-byte
MAC derivable from those points alone (section 2's break). The
signature field is now a full packed multi-tree signature
(`cc_mt_sig_pack`/`unpack`, `CC_TOKEN_SIG_LEN = CC_MT_SIG_WIRE_LEN`,
740 bytes) — much larger than the old 64 bytes, the expected cost of
a hash-based signature over an EC one.

Found and fixed during this build, neither caught by "it builds" —
real bugs, found the same way section 3's gaps were, by testing
properties rather than trusting compilation:

* `SQRTM1_EXP_BE` (the `(p-1)/4` exponent used in decode's sqrt
  correction) had its last byte off by one — caught because a
  self-consistency test (`scalarmult_base` round-tripping through
  `ed_decode`) failed for every point except the base point itself
  (whose sqrt happens to need no correction, so the bug was invisible
  there).
* `mul256`'s column accumulator summed up to 8 near-2^64 partial
  products into one `uint64_t` before a single end-of-column carry
  pass — silently overflowing. Rewritten as a standard limb-by-limb
  schoolbook multiply, carry propagated after every individual
  product. Caught by cross-checking a real sign/verify's intermediate
  `s` value against independent Python bignum arithmetic, not by any
  local test initially (the bug didn't trip on the small scalars a
  first manual check used — overflow needs operands large enough to
  produce several near-2^64 partial products in the same column).

Tests: `tests/test_ed25519.c` (self-consistency: `L·B==identity`,
doubling==self-add, sign/verify round trip, forgery rejection — no
usable official vectors exist for a non-SHA-512 challenge hash),
`tests/test_multitree.c` (same-section and cross-section signing,
cache-miss rebuild, boundary epoch, tampered-path/signature rejection,
cross-key forgery rejection), `tests/test_token.c` (create/verify,
serialize round trip, tampered-signature/claims rejection, epoch-window
expiry, cross-key forgery rejection).

## 5. What this does not cover

Replacing Kyber here is scoped to `cutecontainer`'s own use of it in
`pipe.c`. It is not a general "post-quantum vs. classical" decision for
anything outside this repo, and it does not touch `pompom`, which has no
Kyber or cascade code of its own.

Taking on `pompom` and `emmr-aes` as optional sibling dependencies (section
3a) changes `cutecontainer` from the fully independent base `CLAUDE.md`'s
dependency graph currently describes it as, the same way `prong` already
isn't fully independent once its own `WITH_*` flags are on. `CLAUDE.md`'s
table and dependency graph should get a one-line update once this lands,
not before — the flags are optional and off by default, so nothing changes
until a build actually opts in.

## 6. Real CI found a second, unrelated pre-existing gap

Dispatching `release.yml` on this branch (full Linux/Windows/macOS matrix,
not just `ci.yml`) to validate section 3's `curve_fallback.c` turned up a
second, independent bug: `curve.c`'s `cc_fe_mul` uses `__uint128_t`
unconditionally. That's a GCC/Clang extension requiring a 64-bit target —
it doesn't exist on i686, and MSVC has no 128-bit integer type on any
target width. Confirmed present, unmodified, on `master`: this isn't
something this branch introduced, it was always going to fail the same
way the moment anything tried to actually compile `curve.c` on either
platform (release.yml had apparently never been run before this branch's
dispatch, so nothing had caught it).

Result of that run (id `47426047343`):

| target | result |
|---|---|
| `linux-x86_64` | **pass** — the platform that mattered most: it had zero implementation of the X25519 symbols before section 3's `curve_fallback.c` |
| `linux-i686` | fail — `__uint128_t`, pre-existing, not this branch's bug |
| `windows-x86_64` | fail — same `__uint128_t` issue, via MSVC |
| `windows-i686` | fail — same |
| `macos-arm64` | fail — pre-existing CI infra issue (`macos-14-arm64-us-default` runner unsupported), unrelated to any code |
| `macos-x86_64` | inconclusive — stuck queued, looked like a runner-capacity wait, not a failure |

Not fixed here, left for later: a portable (no-`__uint128_t`) `cc_fe_mul`
would need the same kind of 32-bit-safe split multiply `curve_fallback.c`
already uses for `cc_fe_pack`/`unpack` (`CC_WEAK` is the wrong mechanism
for this one, since `cc_fe_mul` already has a strong, asm-independent C
definition in `curve.c` itself — this is a portability bug in that
definition, not a missing-symbol gap like section 3's).
