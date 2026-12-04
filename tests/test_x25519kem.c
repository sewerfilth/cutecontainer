/*
 * test_x25519kem.c — the X25519-ECIES KEM that replaced kyber.c
 * (docs/CUTECONTAINER-HARDENING.md section 3). Nothing tested the old
 * kyber.c's encaps/decaps either, which is exactly how it stayed a
 * non-functional placeholder unnoticed; this checks the thing a KEM is
 * actually for, not just that round-trips succeed.
 */

#include "cutecontainer/crypt/x25519kem.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

int main(void) {
    uint8_t pk[CC_X25519KEM_PK_LEN], sk[CC_X25519KEM_SK_LEN];
    CHECK("keygen ok", cc_x25519kem_keygen(pk, sk) == 0);

    uint8_t ct[CC_X25519KEM_CT_LEN], ss_enc[CC_X25519KEM_SS_LEN];
    CHECK("encaps ok", cc_x25519kem_encaps(pk, ct, ss_enc) == 0);

    /* the ciphertext must not just be the shared secret in the clear —
     * exactly the hole kyber.c had */
    CHECK("ciphertext differs from the shared secret",
          memcmp(ct, ss_enc, CC_X25519KEM_SS_LEN) != 0);

    uint8_t ss_dec[CC_X25519KEM_SS_LEN];
    CHECK("decaps ok", cc_x25519kem_decaps(sk, ct, ss_dec) == 0);
    CHECK("decaps recovers the same shared secret",
          memcmp(ss_enc, ss_dec, CC_X25519KEM_SS_LEN) == 0);

    /* a second encaps to the same pk must not repeat ct or ss (fresh
     * ephemeral key each time) */
    uint8_t ct2[CC_X25519KEM_CT_LEN], ss_enc2[CC_X25519KEM_SS_LEN];
    CHECK("second encaps ok", cc_x25519kem_encaps(pk, ct2, ss_enc2) == 0);
    CHECK("ciphertext is fresh each encaps", memcmp(ct, ct2, CC_X25519KEM_CT_LEN) != 0);
    CHECK("shared secret is fresh each encaps", memcmp(ss_enc, ss_enc2, CC_X25519KEM_SS_LEN) != 0);

    /* the wrong secret key must not recover the right shared secret —
     * this is the actual property kyber.c's placeholder lacked entirely */
    uint8_t pk2[CC_X25519KEM_PK_LEN], sk2[CC_X25519KEM_SK_LEN];
    CHECK("second keygen ok", cc_x25519kem_keygen(pk2, sk2) == 0);
    uint8_t ss_wrong[CC_X25519KEM_SS_LEN];
    int rc = cc_x25519kem_decaps(sk2, ct, ss_wrong);
    CHECK("wrong secret key does not recover the shared secret",
          rc != 0 || memcmp(ss_enc, ss_wrong, CC_X25519KEM_SS_LEN) != 0);

    /* a bit-flipped ciphertext must not decapsulate to the same secret */
    uint8_t ct_tampered[CC_X25519KEM_CT_LEN];
    memcpy(ct_tampered, ct, CC_X25519KEM_CT_LEN);
    ct_tampered[0] ^= 1;
    uint8_t ss_tampered[CC_X25519KEM_SS_LEN];
    rc = cc_x25519kem_decaps(sk, ct_tampered, ss_tampered);
    CHECK("tampered ciphertext does not recover the same shared secret",
          rc != 0 || memcmp(ss_enc, ss_tampered, CC_X25519KEM_SS_LEN) != 0);

    /* the all-zero point is a degenerate ECDH input (low-order point) and
     * must be rejected, not silently accepted */
    uint8_t zero_pk[CC_X25519KEM_PK_LEN];
    memset(zero_pk, 0, sizeof(zero_pk));
    uint8_t ct3[CC_X25519KEM_CT_LEN], ss3[CC_X25519KEM_SS_LEN];
    rc = cc_x25519kem_encaps(zero_pk, ct3, ss3);
    CHECK("encaps against the all-zero point is rejected", rc != 0);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
