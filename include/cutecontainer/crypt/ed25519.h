#ifndef CUTECONTAINER_CRYPT_ED25519_H
#define CUTECONTAINER_CRYPT_ED25519_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * A Schnorr signature over edwards25519 (the full-addition twisted
 * Edwards curve X25519's Montgomery ladder is birationally equivalent
 * to, but cannot itself compute point addition on). curve.c/curve_fallback.c
 * give a Montgomery-ladder X25519 — correct for the ECDH in x25519kem.h,
 * but a Schnorr verification (s*G =? R + c*Pub) needs to add two
 * different points, which an x-only ladder cannot do. This is that
 * missing piece: Edwards point addition, a mod-L scalar reduction (L is
 * the curve's group order, a different modulus from the field prime
 * curve.c already works in), and a Schnorr sign/verify built on both.
 *
 * Not RFC 8032 EdDSA: the challenge hash uses SHA3-256 (already in this
 * tree) instead of mandating SHA-512, so it isn't wire-compatible with
 * other Ed25519 implementations. Nothing in cutecontainer needs that
 * compatibility — docs/CUTECONTAINER-HARDENING.md section 4's point was
 * a correct, verifiable signature, not interop with an external Ed25519
 * signer. The underlying curve arithmetic (d, the base point, the group
 * order L) is the real, standard edwards25519 — verified independently
 * (docs/CUTECONTAINER-HARDENING.md section 4) — only the hash-to-
 * challenge step is cutecontainer's own.
 */

#define CC_ED25519_SCALAR_LEN 32
#define CC_ED25519_POINT_LEN  32
#define CC_ED25519_SIG_LEN    64   /* R (32) || s (32) */

/* Reduce an arbitrary-length seed to a valid signing scalar (< L). */
void cc_ed25519_scalar_from_seed(const uint8_t *seed, size_t len,
                                 uint8_t scalar[CC_ED25519_SCALAR_LEN]);

/* point = scalar * B (the base point). Returns 0, or -1 on a malformed scalar. */
int cc_ed25519_scalarmult_base(const uint8_t scalar[CC_ED25519_SCALAR_LEN],
                               uint8_t point[CC_ED25519_POINT_LEN]);

/* Schnorr sign/verify. sign's nonce is derived deterministically from
 * (priv, msg) — EdDSA's own rationale: no secure-RNG dependency at
 * signing time, so a broken RNG can't repeat a nonce under the same key. */
int cc_ed25519_sign(const uint8_t priv_scalar[CC_ED25519_SCALAR_LEN],
                    const uint8_t *msg, size_t len,
                    uint8_t sig[CC_ED25519_SIG_LEN]);

/* Returns 0 if valid, -1 otherwise (bad signature or malformed encoding). */
int cc_ed25519_verify(const uint8_t pub_point[CC_ED25519_POINT_LEN],
                      const uint8_t *msg, size_t len,
                      const uint8_t sig[CC_ED25519_SIG_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* CUTECONTAINER_CRYPT_ED25519_H */
