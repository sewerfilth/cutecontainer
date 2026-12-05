/*
 * ed25519.c — Edwards point addition, mod-L scalar arithmetic, and a
 * Schnorr sign/verify built on both. See ed25519.h for why this exists:
 * curve.c's Montgomery ladder (correct for the ECDH in x25519kem.c)
 * cannot do point addition, which Schnorr needs.
 *
 * d, the base point and the group order L are the real, standard
 * edwards25519 constants, computed with exact (Python) big-integer
 * arithmetic rather than transcribed from memory, and cross-checked
 * against multiple independent published sources before use (see
 * docs/CUTECONTAINER-HARDENING.md section 4). The sqrt used by decode
 * (exponent (p+3)/8) was validated the same way: computed and confirmed
 * on-curve before being carried over here as a fixed exponent.
 */

#include "cutecontainer/crypt/ed25519.h"
#include "cutecontainer/crypt/curve.h"
#include "cutecontainer/crypt/sha3.h"
#include <string.h>

/* ---- d, the base point B, as exact field constants (radix-2^51 limbs,
 * computed with exact arithmetic — see docs/CUTECONTAINER-HARDENING.md §4) ---- */

static const cc_fe ED_D = { { 0x34dca135978a3ULL, 0x1a8283b156ebdULL, 0x5e7a26001c029ULL,
                              0x739c663a03cbbULL, 0x52036cee2b6ffULL } };
static const cc_fe BASE_X = { { 0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL,
                                0x1ff60527118feULL, 0x216936d3cd6e5ULL } };
static const cc_fe BASE_Y = { { 0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL,
                                0x3333333333333ULL, 0x6666666666666ULL } };
static const cc_fe BASE_XY = { { 0x68ab3a5b7dda3ULL, 0xeea2a5eadbbULL, 0x2af8df483c27eULL,
                                 0x332b375274732ULL, 0x67875f0fd78b7ULL } };

/* L = 2^252 + 27742317777372353535851937790883648493, little-endian bytes
 * (exact arithmetic — see docs/CUTECONTAINER-HARDENING.md §4). */
static const uint8_t L_BYTES[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

/* (p+3)/8 = 2^252 - 2, big-endian — the sqrt exponent for decode. */
static const uint8_t SQRT_EXP_BE[32] = {
    0x0f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
};

typedef struct { cc_fe X, Y, Z, T; } edp;

static void ed_identity(edp *r) {
    cc_fe_zero(&r->X);
    cc_fe_one(&r->Y);
    cc_fe_one(&r->Z);
    cc_fe_zero(&r->T);
}

/* Unified addition (add-2008-hwcd-3), complete for a=-1 with non-square
 * d (true here) — valid for doubling (P+P) too, no special-casing. */
static void ed_add(edp *r, const edp *p1, const edp *p2) {
    cc_fe a, b, c, d2, e, f, g, h, t0, t1;
    cc_fe_sub(&t0, &p1->Y, &p1->X);
    cc_fe_sub(&t1, &p2->Y, &p2->X);
    cc_fe_mul(&a, &t0, &t1);
    cc_fe_add(&t0, &p1->Y, &p1->X);
    cc_fe_add(&t1, &p2->Y, &p2->X);
    cc_fe_mul(&b, &t0, &t1);
    cc_fe_mul(&t0, &p1->T, &p2->T);
    cc_fe_add(&t1, &t0, &t0);
    cc_fe_mul(&c, &t1, &ED_D);
    cc_fe_mul(&t0, &p1->Z, &p2->Z);
    cc_fe_add(&d2, &t0, &t0);
    cc_fe_sub(&e, &b, &a);
    cc_fe_sub(&f, &d2, &c);
    cc_fe_add(&g, &d2, &c);
    cc_fe_add(&h, &b, &a);
    cc_fe_mul(&r->X, &e, &f);
    cc_fe_mul(&r->Y, &g, &h);
    cc_fe_mul(&r->Z, &f, &g);
    cc_fe_mul(&r->T, &e, &h);
}

static void ed_scalarmult_point(edp *r, const uint8_t scalar[32], const edp *base) {
    edp acc; ed_identity(&acc);
    for (int byte = 31; byte >= 0; byte--) {
        for (int bit = 7; bit >= 0; bit--) {
            edp doubled;
            ed_add(&doubled, &acc, &acc);
            acc = doubled;
            if ((scalar[byte] >> bit) & 1) {
                edp added;
                ed_add(&added, &acc, base);
                acc = added;
            }
        }
    }
    *r = acc;
}

static int ed_encode(uint8_t out[32], const edp *p) {
    cc_fe zinv, x, y;
    cc_fe_inv(&zinv, &p->Z);
    cc_fe_mul(&x, &p->X, &zinv);
    cc_fe_mul(&y, &p->Y, &zinv);
    cc_fe_pack(out, &y);
    uint8_t xb[32];
    cc_fe_pack(xb, &x);
    out[31] = (uint8_t)((out[31] & 0x7f) | ((xb[0] & 1) << 7));
    return 0;
}

/* General field exponentiation by a fixed, public exponent (big-endian
 * bytes) — only ever called with SQRT_EXP_BE, which is public, so a
 * plain square-and-multiply (not constant-time) is fine. */
static void fe_pow_be(cc_fe *r, const cc_fe *base, const uint8_t exp_be[32]) {
    cc_fe acc; cc_fe_one(&acc);
    for (int i = 0; i < 32; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            cc_fe_sqr(&acc, &acc);
            if ((exp_be[i] >> bit) & 1) cc_fe_mul(&acc, &acc, base);
        }
    }
    *r = acc;
}

static int fe_is_zero(const cc_fe *a) {
    cc_fe t = *a;
    cc_fe_reduce(&t);
    uint64_t acc = 0;
    for (int i = 0; i < 5; i++) acc |= t.v[i];
    return acc == 0;
}

static int fe_equal(const cc_fe *a, const cc_fe *b) {
    cc_fe d3;
    cc_fe_sub(&d3, a, b);
    return fe_is_zero(&d3);
}

static int ed_decode(edp *r, const uint8_t in[32]) {
    uint8_t sign = in[31] >> 7;
    cc_fe y;
    cc_fe_unpack(&y, in);   /* cc_fe_unpack already masks the top bit */

    cc_fe y2, u, v, vy2, dv;
    cc_fe_sqr(&y2, &y);
    cc_fe one; cc_fe_one(&one);
    cc_fe_sub(&u, &y2, &one);               /* u = y^2 - 1 */
    cc_fe_mul(&dv, &ED_D, &y2);
    cc_fe_add(&v, &dv, &one);               /* v = d*y^2 + 1 */

    cc_fe vinv, uv, x;
    cc_fe_inv(&vinv, &v);
    cc_fe_mul(&uv, &u, &vinv);
    fe_pow_be(&x, &uv, SQRT_EXP_BE);

    cc_fe check;
    cc_fe_sqr(&check, &x);
    if (!fe_equal(&check, &uv)) {
        /* x*I where I = sqrt(-1): I = 2^((p-1)/4) mod p, precomputed is
         * overkill here — recompute via fe_pow_be with that exponent. */
        /* (p-1)/4 = 2^253 - 5 (exact arithmetic), big-endian. */
        static const uint8_t SQRTM1_EXP_BE[32] = {
            0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfb,
        };
        cc_fe two; cc_fe_one(&two); cc_fe_add(&two, &two, &two);
        cc_fe sqrtm1;
        fe_pow_be(&sqrtm1, &two, SQRTM1_EXP_BE);
        cc_fe_mul(&x, &x, &sqrtm1);
        cc_fe_sqr(&check, &x);
        if (!fe_equal(&check, &uv)) return -1;  /* uv not a square: invalid point */
    }

    uint8_t xb[32];
    cc_fe_pack(xb, &x);
    if ((xb[0] & 1) != sign) {
        cc_fe zero;
        cc_fe_zero(&zero);
        cc_fe_sub(&x, &zero, &x);
    }

    r->X = x;
    r->Y = y;
    cc_fe_one(&r->Z);
    cc_fe_mul(&r->T, &x, &y);
    return 0;
}

/* ---- mod-L scalar arithmetic: binary long division, correctness over
 * speed — this isn't a hot path, and a hand-verified textbook reduction
 * is far less likely to hide a subtle bug than a hand-tuned Barrett one. ---- */

typedef struct { uint32_t w[16]; } wide512;   /* little-endian 32-bit words */
typedef struct { uint32_t w[8]; } wide256;

static void mul256(wide512 *out, const uint8_t a[32], const uint8_t b[32]) {
    uint32_t aw[8], bw[8];
    for (int i = 0; i < 8; i++) {
        aw[i] = (uint32_t)a[4*i] | (uint32_t)a[4*i+1] << 8 | (uint32_t)a[4*i+2] << 16 | (uint32_t)a[4*i+3] << 24;
        bw[i] = (uint32_t)b[4*i] | (uint32_t)b[4*i+1] << 8 | (uint32_t)b[4*i+2] << 16 | (uint32_t)b[4*i+3] << 24;
    }
    /* Schoolbook multiply with the carry propagated after every single
     * 32x32->64 product, not summed across a whole column first: up to
     * 8 near-2^64 partial products land in one column, which overflows
     * a plain uint64_t accumulator before a single end-of-column carry
     * pass can catch it. */
    uint32_t w[16] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 8; j++) {
            uint64_t t = (uint64_t)aw[i] * bw[j] + w[i+j] + carry;
            w[i+j] = (uint32_t)t;
            carry = t >> 32;
        }
        int k = i + 8;
        while (carry) {
            uint64_t t = (uint64_t)w[k] + carry;
            w[k] = (uint32_t)t;
            carry = t >> 32;
            k++;
        }
    }
    memcpy(out->w, w, sizeof(w));
}

static void add512_256(wide512 *acc, const uint8_t c[32]) {
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t cw = (uint32_t)c[4*i] | (uint32_t)c[4*i+1] << 8 | (uint32_t)c[4*i+2] << 16 | (uint32_t)c[4*i+3] << 24;
        uint64_t v = (uint64_t)acc->w[i] + cw + carry;
        acc->w[i] = (uint32_t)v;
        carry = v >> 32;
    }
    for (int i = 8; i < 16 && carry; i++) {
        uint64_t v = (uint64_t)acc->w[i] + carry;
        acc->w[i] = (uint32_t)v;
        carry = v >> 32;
    }
}

static int ge256(const wide256 *a, const wide256 *b) {
    for (int i = 7; i >= 0; i--) {
        if (a->w[i] != b->w[i]) return a->w[i] > b->w[i];
    }
    return 1;
}
static void sub256(wide256 *r, const wide256 *a, const wide256 *b) {
    int64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        int64_t v = (int64_t)a->w[i] - b->w[i] - borrow;
        if (v < 0) { v += ((int64_t)1 << 32); borrow = 1; } else borrow = 0;
        r->w[i] = (uint32_t)v;
    }
}

/* out = n mod L, for n up to 512 bits. Binary long division: shift the
 * remainder left by one bit, bring in the next bit of n, subtract L if
 * the remainder is now >= L. 512 iterations of cheap 8-word ops. */
static void sc_reduce_wide(uint8_t out[32], const wide512 *n) {
    wide256 L; memcpy(L.w, L_BYTES, 32);   /* same byte layout, little-endian */
    wide256 rem = {0};
    for (int bitpos = 511; bitpos >= 0; bitpos--) {
        int word = bitpos / 32, bit = bitpos % 32;
        uint32_t nb = (n->w[word] >> bit) & 1;
        /* rem = (rem << 1) | nb */
        uint32_t carry = nb;
        for (int i = 0; i < 8; i++) {
            uint32_t next_carry = rem.w[i] >> 31;
            rem.w[i] = (rem.w[i] << 1) | carry;
            carry = next_carry;
        }
        if (ge256(&rem, &L)) sub256(&rem, &rem, &L);
    }
    memcpy(out, rem.w, 32);
}

static void sc_reduce32(uint8_t out[32], const uint8_t in[32]) {
    wide512 n = {0};
    for (int i = 0; i < 8; i++)
        n.w[i] = (uint32_t)in[4*i] | (uint32_t)in[4*i+1] << 8 | (uint32_t)in[4*i+2] << 16 | (uint32_t)in[4*i+3] << 24;
    sc_reduce_wide(out, &n);
}

static void sc_reduce64(uint8_t out[32], const uint8_t in[64]) {
    wide512 n;
    for (int i = 0; i < 16; i++)
        n.w[i] = (uint32_t)in[4*i] | (uint32_t)in[4*i+1] << 8 | (uint32_t)in[4*i+2] << 16 | (uint32_t)in[4*i+3] << 24;
    sc_reduce_wide(out, &n);
}

/* out = (a*b + c) mod L */
static void sc_muladd(uint8_t out[32], const uint8_t a[32], const uint8_t b[32], const uint8_t c[32]) {
    wide512 prod;
    mul256(&prod, a, b);
    add512_256(&prod, c);
    sc_reduce_wide(out, &prod);
}

/* ---- public API ---- */

void cc_ed25519_scalar_from_seed(const uint8_t *seed, size_t len, uint8_t scalar[32]) {
    cc_sha3_ctx shake;
    cc_shake256_init(&shake);
    const uint8_t label[] = "cutecrypt-ed25519-scalar-v1";
    cc_shake256_absorb(&shake, label, sizeof(label) - 1);
    cc_shake256_absorb(&shake, seed, len);
    uint8_t wide[64];
    cc_shake256_squeeze(&shake, wide, sizeof(wide));
    sc_reduce64(scalar, wide);
    memset(wide, 0, sizeof(wide));
}

int cc_ed25519_scalarmult_base(const uint8_t scalar[32], uint8_t point[32]) {
    edp base = { BASE_X, BASE_Y, { {1,0,0,0,0} }, BASE_XY };
    edp r;
    ed_scalarmult_point(&r, scalar, &base);
    return ed_encode(point, &r);
}

static void ed25519_pubkey(const uint8_t priv[32], uint8_t pub[32]) {
    cc_ed25519_scalarmult_base(priv, pub);
}

int cc_ed25519_sign(const uint8_t priv_scalar[32], const uint8_t *msg, size_t len, uint8_t sig[64]) {
    uint8_t pub[32];
    ed25519_pubkey(priv_scalar, pub);

    /* deterministic nonce: r = reduce(SHAKE256("nonce" || priv || msg)) */
    cc_sha3_ctx shake;
    cc_shake256_init(&shake);
    const uint8_t nonce_label[] = "cutecrypt-ed25519-nonce-v1";
    cc_shake256_absorb(&shake, nonce_label, sizeof(nonce_label) - 1);
    cc_shake256_absorb(&shake, priv_scalar, 32);
    cc_shake256_absorb(&shake, msg, len);
    uint8_t wide[64];
    cc_shake256_squeeze(&shake, wide, sizeof(wide));
    uint8_t r[32];
    sc_reduce64(r, wide);
    memset(wide, 0, sizeof(wide));

    uint8_t R[32];
    cc_ed25519_scalarmult_base(r, R);

    /* c = reduce(SHA3-256("challenge" || R || pub || msg)) */
    cc_sha3_ctx sha;
    cc_sha3_256_init(&sha);
    const uint8_t chal_label[] = "cutecrypt-ed25519-challenge-v1";
    cc_sha3_256_update(&sha, chal_label, sizeof(chal_label) - 1);
    cc_sha3_256_update(&sha, R, 32);
    cc_sha3_256_update(&sha, pub, 32);
    cc_sha3_256_update(&sha, msg, len);
    uint8_t c_hash[32];
    cc_sha3_256_final(&sha, c_hash);
    uint8_t c[32];
    sc_reduce32(c, c_hash);

    uint8_t s[32];
    sc_muladd(s, c, priv_scalar, r);

    memcpy(sig, R, 32);
    memcpy(sig + 32, s, 32);
    memset(r, 0, 32);
    return 0;
}

int cc_ed25519_verify(const uint8_t pub_point[32], const uint8_t *msg, size_t len, const uint8_t sig[64]) {
    const uint8_t *R_bytes = sig;
    const uint8_t *s = sig + 32;

    edp R_pt, pub_pt;
    if (ed_decode(&R_pt, R_bytes) != 0) return -1;
    if (ed_decode(&pub_pt, pub_point) != 0) return -1;

    cc_sha3_ctx sha;
    cc_sha3_256_init(&sha);
    const uint8_t chal_label[] = "cutecrypt-ed25519-challenge-v1";
    cc_sha3_256_update(&sha, chal_label, sizeof(chal_label) - 1);
    cc_sha3_256_update(&sha, R_bytes, 32);
    cc_sha3_256_update(&sha, pub_point, 32);
    cc_sha3_256_update(&sha, msg, len);
    uint8_t c_hash[32];
    cc_sha3_256_final(&sha, c_hash);
    uint8_t c[32];
    sc_reduce32(c, c_hash);

    uint8_t lhs[32];
    if (cc_ed25519_scalarmult_base(s, lhs) != 0) return -1;

    edp c_pub, rhs_pt;
    ed_scalarmult_point(&c_pub, c, &pub_pt);
    ed_add(&rhs_pt, &R_pt, &c_pub);
    uint8_t rhs[32];
    ed_encode(rhs, &rhs_pt);

    return memcmp(lhs, rhs, 32) == 0 ? 0 : -1;
}
