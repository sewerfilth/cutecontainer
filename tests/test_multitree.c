/*
 * test_multitree.c — the two-layer XMSS^MT-style signature scheme
 * (docs/CUTECONTAINER-HARDENING.md section 4, component 2) that
 * cascade.c's epoch signing is moving to.
 */

#include "cutecontainer/crypt/multitree.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

int main(void) {
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 7 + 3);

    cc_mt_key key;
    CHECK("keygen ok", cc_mt_keygen(&key, seed, "cutecrypt.multitree.test") == 0);

    cc_mt_pubkey pub;
    cc_mt_pubkey_from(&pub, &key);

    const uint8_t msg[] = "epoch message one";
    cc_mt_sig sig;
    CHECK("sign at epoch 0 ok", cc_mt_sign(&sig, msg, sizeof(msg) - 1, &key, 0) == 0);
    CHECK("verify accepts a genuine signature at epoch 0",
          cc_mt_verify(&sig, msg, sizeof(msg) - 1, &pub) == 0);

    /* an epoch in the SAME section (exercises the section cache reuse path) */
    cc_mt_sig sig_same_section;
    CHECK("sign at epoch 1 ok (same section)",
          cc_mt_sign(&sig_same_section, msg, sizeof(msg) - 1, &key, 1) == 0);
    CHECK("verify accepts epoch 1",
          cc_mt_verify(&sig_same_section, msg, sizeof(msg) - 1, &pub) == 0);

    /* an epoch in a DIFFERENT section (exercises a cache miss + rebuild) */
    cc_mt_sig sig_other_section;
    CHECK("sign at epoch 300 ok (different section)",
          cc_mt_sign(&sig_other_section, msg, sizeof(msg) - 1, &key, 300) == 0);
    CHECK("verify accepts epoch 300",
          cc_mt_verify(&sig_other_section, msg, sizeof(msg) - 1, &pub) == 0);

    /* the last valid epoch, to exercise the top edge of both trees */
    cc_mt_sig sig_last;
    CHECK("sign at the last epoch ok",
          cc_mt_sign(&sig_last, msg, sizeof(msg) - 1, &key, CC_MT_MAX_EPOCH - 1) == 0);
    CHECK("verify accepts the last epoch",
          cc_mt_verify(&sig_last, msg, sizeof(msg) - 1, &pub) == 0);

    CHECK("sign rejects an out-of-range epoch",
          cc_mt_sign(&sig_last, msg, sizeof(msg) - 1, &key, CC_MT_MAX_EPOCH) != 0);

    /* forgery: this is exactly the break cascade.c had — a signature
     * must not be reproducible from the public key alone */
    cc_mt_sig forged;
    memcpy(&forged, &sig, sizeof(forged));
    forged.msg_sig[10] ^= 0x01;
    CHECK("verify rejects a tampered message signature",
          cc_mt_verify(&forged, msg, sizeof(msg) - 1, &pub) != 0);

    memcpy(&forged, &sig, sizeof(forged));
    forged.link_sig[10] ^= 0x01;
    CHECK("verify rejects a tampered link signature",
          cc_mt_verify(&forged, msg, sizeof(msg) - 1, &pub) != 0);

    memcpy(&forged, &sig, sizeof(forged));
    forged.path0[0][0] ^= 0x01;
    CHECK("verify rejects a tampered top-tree auth path",
          cc_mt_verify(&forged, msg, sizeof(msg) - 1, &pub) != 0);

    memcpy(&forged, &sig, sizeof(forged));
    forged.path1[0][0] ^= 0x01;
    CHECK("verify rejects a tampered section-tree auth path",
          cc_mt_verify(&forged, msg, sizeof(msg) - 1, &pub) != 0);

    CHECK("verify rejects the signature over a different message",
          cc_mt_verify(&sig, (const uint8_t *)"different message", 18, &pub) != 0);

    /* a signature from a different keypair's epoch 0 must not verify
     * under this pubkey — the forgery cascade.c actually had */
    uint8_t other_seed[32];
    memcpy(other_seed, seed, 32);
    other_seed[0] ^= 0xFF;
    cc_mt_key other_key;
    cc_mt_keygen(&other_key, other_seed, "cutecrypt.multitree.test");
    cc_mt_sig other_sig;
    cc_mt_sign(&other_sig, msg, sizeof(msg) - 1, &other_key, 0);
    CHECK("verify rejects a different key's signature under this pubkey",
          cc_mt_verify(&other_sig, msg, sizeof(msg) - 1, &pub) != 0);

    printf("\n%d/%d checks passed\n", total - fails, total);
    return fails ? 1 : 0;
}
