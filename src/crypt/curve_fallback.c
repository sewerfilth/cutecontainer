/*
 * curve_fallback.c — portable C fallback for curve.c's field ops and the
 * X25519 Montgomery ladder.
 *
 * asm/<arch>/crypt/cascade/{fe25519,scalarmult}.S provide cc_fe_zero/one/add/
 * sub/cswap/pack/unpack and cc_scalarmult{,_base}/cc_scalar_clamp, but —
 * per CMakeLists.txt — only when APPLE: Mach-O-specific relocations and
 * section directives. On every other platform (Linux, Windows/MSVC,
 * wasm/generic) those symbols had no implementation at all. A static
 * library doesn't resolve symbols when the archive is built, only when
 * something actually calls in, so this stayed invisible until something
 * did: cc_cascade_* already pulls cc_scalarmult_base, and the new
 * cc_x25519kem_* (docs/CUTECONTAINER-HARDENING.md section 3) pulls
 * cc_scalarmult too.
 *
 * Weak so the Apple asm (where present) still overrides this; everywhere
 * else, this is the only implementation.
 *
 * The ladder is RFC 7748 §5's reference Montgomery ladder, transcribed
 * directly — not a novel implementation — using cc_fe_mul/_sqr/_reduce
 * from curve.c, which are checked against RFC 7748 §6.1 vectors in
 * tests/test_curve25519.c (that test exercises this fallback's
 * cc_scalarmult{,_base} directly on any non-Apple build, and on Apple
 * both this and the asm are exercised: this file by itself in no other
 * weak-shadowed TU, the asm by the real cc_scalarmult_base it overrides).
 */

#include <cutecontainer/crypt/curve.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define CC_WEAK __attribute__((weak))
#else
#define CC_WEAK
#endif

CC_WEAK void cc_fe_zero(cc_fe *r) { memset(r->v, 0, sizeof(r->v)); }

CC_WEAK void cc_fe_one(cc_fe *r) {
    memset(r->v, 0, sizeof(r->v));
    r->v[0] = 1;
}

CC_WEAK void cc_fe_add(cc_fe *r, const cc_fe *a, const cc_fe *b) {
    for (int i = 0; i < 5; i++) r->v[i] = a->v[i] + b->v[i];
}

/* a - b + 2p, limb-wise: 2p's limbs (p = 2^255 - 19, radix 2^51) keep
 * every result limb non-negative without an intermediate borrow/reduce,
 * the standard ref10-style trick for radix-51 field subtraction. */
CC_WEAK void cc_fe_sub(cc_fe *r, const cc_fe *a, const cc_fe *b) {
    static const uint64_t two_p[5] = {
        ((uint64_t)1 << 51) * 2 - 38,
        ((uint64_t)1 << 51) * 2 - 2,
        ((uint64_t)1 << 51) * 2 - 2,
        ((uint64_t)1 << 51) * 2 - 2,
        ((uint64_t)1 << 51) * 2 - 2,
    };
    for (int i = 0; i < 5; i++) r->v[i] = a->v[i] + two_p[i] - b->v[i];
}

CC_WEAK void cc_fe_cswap(cc_fe *a, cc_fe *b, uint64_t swap) {
    uint64_t mask = (uint64_t)0 - swap;
    for (int i = 0; i < 5; i++) {
        uint64_t t = mask & (a->v[i] ^ b->v[i]);
        a->v[i] ^= t;
        b->v[i] ^= t;
    }
}

/* No __int128: MSVC, one of this fallback's actual targets (Windows has
 * no asm for this at all), doesn't have it. The accumulator never needs
 * more than 64 bits as long as it's drained to under 8 leftover bits
 * before the next 51-bit limb goes in (51 + 7 = 58, well under 64). */
CC_WEAK void cc_fe_pack(uint8_t out[32], const cc_fe *a) {
    cc_fe t = *a;
    cc_fe_reduce(&t);
    uint64_t acc = 0;
    int bits = 0, pos = 0;
    for (int i = 0; i < 5; i++) {
        acc |= t.v[i] << bits;
        bits += 51;
        while (bits >= 8 && pos < 32) {
            out[pos++] = (uint8_t)acc;
            acc >>= 8;
            bits -= 8;
        }
    }
    while (pos < 32) { out[pos++] = (uint8_t)acc; acc >>= 8; }
}

CC_WEAK void cc_fe_unpack(cc_fe *r, const uint8_t in[32]) {
    uint8_t masked[32];
    memcpy(masked, in, 32);
    masked[31] &= 0x7f;   /* RFC 7748 §5: mask the top bit when decoding u */

    uint64_t acc = 0;
    int bits = 0, pos = 0;
    const uint64_t mask51 = ((uint64_t)1 << 51) - 1;
    for (int i = 0; i < 5; i++) {
        while (bits < 51 && pos < 32) {
            acc |= (uint64_t)masked[pos++] << bits;
            bits += 8;
        }
        r->v[i] = acc & mask51;
        acc >>= 51;
        bits -= 51;
    }
}

CC_WEAK void cc_scalar_clamp(cc_scalar *s) {
    s->v[0] &= 248;
    s->v[31] &= 127;
    s->v[31] |= 64;
}

/* a24 = (486662 - 2) / 4, the Montgomery curve constant for Curve25519. */
static void fe_from_u64(cc_fe *r, uint64_t v) {
    memset(r->v, 0, sizeof(r->v));
    r->v[0] = v;
}

CC_WEAK void cc_scalarmult(cc_point *r, const cc_scalar *s, const cc_point *p) {
    cc_fe x1, x2, z2, x3, z3, a24;
    cc_fe_unpack(&x1, p->v);
    cc_fe_one(&x2);
    cc_fe_zero(&z2);
    x3 = x1;
    cc_fe_one(&z3);
    fe_from_u64(&a24, 121665);

    uint64_t swap = 0;
    for (int t = 254; t >= 0; t--) {
        uint64_t kt = (s->v[t / 8] >> (t % 8)) & 1;
        swap ^= kt;
        cc_fe_cswap(&x2, &x3, swap);
        cc_fe_cswap(&z2, &z3, swap);
        swap = kt;

        cc_fe A, AA, B, BB, E, C, D, DA, CB, t0, t1;
        cc_fe_add(&A, &x2, &z2);
        cc_fe_sqr(&AA, &A);
        cc_fe_sub(&B, &x2, &z2);
        cc_fe_sqr(&BB, &B);
        cc_fe_sub(&E, &AA, &BB);
        cc_fe_add(&C, &x3, &z3);
        cc_fe_sub(&D, &x3, &z3);
        cc_fe_mul(&DA, &D, &A);
        cc_fe_mul(&CB, &C, &B);

        cc_fe_add(&t0, &DA, &CB);
        cc_fe_sqr(&x3, &t0);
        cc_fe_sub(&t1, &DA, &CB);
        cc_fe_sqr(&t1, &t1);
        cc_fe_mul(&z3, &x1, &t1);

        cc_fe_mul(&x2, &AA, &BB);
        cc_fe_mul(&t0, &a24, &E);
        cc_fe_add(&t0, &AA, &t0);
        cc_fe_mul(&z2, &E, &t0);
    }
    cc_fe_cswap(&x2, &x3, swap);
    cc_fe_cswap(&z2, &z3, swap);

    cc_fe z2_inv, out;
    cc_fe_inv(&z2_inv, &z2);
    cc_fe_mul(&out, &x2, &z2_inv);
    cc_fe_pack(r->v, &out);
}

CC_WEAK void cc_scalarmult_base(cc_point *r, const cc_scalar *s) {
    cc_point base;
    memset(base.v, 0, sizeof(base.v));
    base.v[0] = 9;
    cc_scalarmult(r, s, &base);
}
