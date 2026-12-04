#ifndef CUTECONTAINER_CRYPT_X25519KEM_H
#define CUTECONTAINER_CRYPT_X25519KEM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * X25519-ECIES — a single-recipient KEM built from curve.c's X25519.
 *
 * Replaces cc_kyber_* (ML-KEM-768), which never actually used the
 * recipient's key: see docs/CUTECONTAINER-HARDENING.md section 2/3.
 * This does the real thing with a primitive curve.c already has,
 * verified against RFC 7748 test vectors in tests/test_curve25519.c.
 *
 * Shared secret: SHAKE-256("cutecrypt-x25519kem-v1" || ECDH-point ||
 * ephemeral-pk || recipient-pk). Binding both public keys into the KDF,
 * not just the raw ECDH output, is standard ECIES hygiene (keeps the
 * shared secret tied to who it's for, not just what the math produced).
 *
 * All-zero ECDH output (the low-order-point degenerate case X25519 can
 * produce from an adversarial or corrupted point) is rejected rather
 * than fed to the KDF.
 */

#define CC_X25519KEM_PK_LEN   32
#define CC_X25519KEM_SK_LEN   32
#define CC_X25519KEM_CT_LEN   32   /* ephemeral public key */
#define CC_X25519KEM_SS_LEN   32

/* Generate a keypair. sk is 32 random bytes (clamped on use, not stored
 * clamped); pk = X25519(sk, 9). Returns 0 on success. */
int cc_x25519kem_keygen(
    uint8_t pk[CC_X25519KEM_PK_LEN],
    uint8_t sk[CC_X25519KEM_SK_LEN]
);

/* Encapsulate: a fresh ephemeral keypair, ECDH with pk, ct = ephemeral pk.
 * Returns 0 on success, -1 if the ECDH output is degenerate (vanishingly
 * unlikely for a well-formed pk; checked anyway). */
int cc_x25519kem_encaps(
    const uint8_t pk[CC_X25519KEM_PK_LEN],
    uint8_t ct[CC_X25519KEM_CT_LEN],
    uint8_t ss[CC_X25519KEM_SS_LEN]
);

/* Decapsulate: ECDH(sk, ct) recovers the same shared secret.
 * Returns 0 on success, -1 if the ECDH output is degenerate. */
int cc_x25519kem_decaps(
    const uint8_t sk[CC_X25519KEM_SK_LEN],
    const uint8_t ct[CC_X25519KEM_CT_LEN],
    uint8_t ss[CC_X25519KEM_SS_LEN]
);

#ifdef __cplusplus
}
#endif

#endif /* CUTECONTAINER_CRYPT_X25519KEM_H */
