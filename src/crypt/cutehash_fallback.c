/*
 * cutehash_fallback.c — portable C implementation of cc_cute_compress
 * and cc_cute_namespace.
 *
 * The Apple builds use hand-tuned ASM (asm/{x86_64,aarch64}/crypt/
 * cascade/cutehash.S), which is Mach-O-only and isn't gated for ELF or
 * COFF. On every other platform CMake omits the ASM file, so the
 * symbols below take over.
 *
 * This implementation is a straight transliteration of the x86_64 ASM
 * (cross-checked against the aarch64 ASM — both encode the same
 * algorithm). All multi-byte reads/writes are little-endian per the
 * cutehash.h spec.
 */

#if !defined(__APPLE__)

#include <stdint.h>
#include <string.h>
#include "cutecontainer/crypt/cutehash.h"

/* Permutation schedule applied between rounds — identical in both ASM
 * implementations. From asm/.../cutehash.S Lcute_perm{,_x86}. */
static const uint8_t CUTE_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static inline uint32_t load_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] <<  8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void store_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >>  8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

/* BLAKE-style quarter-round. Rotation constants match the ASM:
 *   16, 12, 8, 7 (right rotates). */
static inline void G(uint32_t *s, int a, int b, int c, int d,
                     uint32_t mx, uint32_t my) {
    s[a] = s[a] + s[b] + mx;
    s[d] = ror32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = ror32(s[b] ^ s[c], 12);

    s[a] = s[a] + s[b] + my;
    s[d] = ror32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = ror32(s[b] ^ s[c], 7);
}

void cc_cute_compress(
    const uint8_t ns[CC_CUTE_NS_LEN],
    const uint8_t a[CC_CUTE_INPUT_LEN],
    const uint8_t b[CC_CUTE_INPUT_LEN],
    uint64_t counter,
    uint32_t mode,
    uint8_t out[CC_CUTE_HASH_LEN]
) {
    uint32_t state[16];
    uint32_t init[8];      /* state[0..7] snapshot for feed-forward */
    uint32_t msg[16];      /* m[0..7] = a, m[8..15] = b */
    uint8_t  perm[16];     /* permuted indices, identity at round 0 */

    /* Row 0-1: namespace */
    for (int i = 0; i < 8; i++) {
        state[i] = load_u32_le(ns + 4 * i);
    }
    /* Row 2: counter_lo, counter_hi, mode, sentinel */
    state[8]  = (uint32_t)(counter & 0xFFFFFFFFu);
    state[9]  = (uint32_t)(counter >> 32);
    state[10] = mode;
    state[11] = CC_CUTE_SENTINEL;
    /* Row 3: (a XOR b) first 16 bytes — the ASM only XORs 16 bytes, not 32 */
    for (int i = 0; i < 4; i++) {
        state[12 + i] = load_u32_le(a + 4 * i) ^ load_u32_le(b + 4 * i);
    }

    memcpy(init, state, sizeof init);

    for (int i = 0; i < 8; i++) {
        msg[i]     = load_u32_le(a + 4 * i);
        msg[8 + i] = load_u32_le(b + 4 * i);
    }
    for (int i = 0; i < 16; i++) perm[i] = (uint8_t)i;

    for (int r = 0; r < 7; r++) {
        /* Column rounds */
        G(state, 0, 4,  8, 12, msg[perm[0]], msg[perm[1]]);
        G(state, 1, 5,  9, 13, msg[perm[2]], msg[perm[3]]);
        G(state, 2, 6, 10, 14, msg[perm[4]], msg[perm[5]]);
        G(state, 3, 7, 11, 15, msg[perm[6]], msg[perm[7]]);
        /* Diagonal rounds */
        G(state, 0, 5, 10, 15, msg[perm[ 8]], msg[perm[ 9]]);
        G(state, 1, 6, 11, 12, msg[perm[10]], msg[perm[11]]);
        G(state, 2, 7,  8, 13, msg[perm[12]], msg[perm[13]]);
        G(state, 3, 4,  9, 14, msg[perm[14]], msg[perm[15]]);
        /* Permute indices for next round */
        uint8_t next[16];
        for (int i = 0; i < 16; i++) next[i] = CUTE_PERM[perm[i]];
        memcpy(perm, next, sizeof perm);
    }

    /* Feed-forward: out[i] = state[i] ^ state[i+8] ^ init[i] for i in 0..7 */
    for (int i = 0; i < 8; i++) {
        store_u32_le(out + 4 * i, state[i] ^ state[8 + i] ^ init[i]);
    }
}

void cc_cute_namespace(
    uint8_t ns[CC_CUTE_NS_LEN],
    const char *context,
    size_t context_len
) {
    /* The ASM only consumes the first 64 bytes of context (one block
     * pair); longer inputs are truncated. Match that exactly. */
    uint8_t zero_ns[CC_CUTE_NS_LEN] = {0};
    uint8_t padded_a[CC_CUTE_INPUT_LEN] = {0};
    uint8_t padded_b[CC_CUTE_INPUT_LEN] = {0};

    size_t a_len = context_len > CC_CUTE_INPUT_LEN ? CC_CUTE_INPUT_LEN : context_len;
    if (a_len > 0) memcpy(padded_a, context, a_len);

    if (context_len > CC_CUTE_INPUT_LEN) {
        size_t b_len = context_len - CC_CUTE_INPUT_LEN;
        if (b_len > CC_CUTE_INPUT_LEN) b_len = CC_CUTE_INPUT_LEN;
        memcpy(padded_b, context + CC_CUTE_INPUT_LEN, b_len);
    }

    cc_cute_compress(zero_ns, padded_a, padded_b, /*counter=*/0, /*mode=*/0, ns);
}

#endif /* !__APPLE__ */
