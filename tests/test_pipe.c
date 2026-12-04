/*
 * test_pipe.c — end-to-end .cute pipe round-trip (docs/CUTECONTAINER-
 * HARDENING.md section 3). Nothing tested cc_pipe_encrypt/decrypt before
 * this either — the kyber.c placeholder it used to call had no test
 * exercising it, which is exactly how it stayed non-functional.
 */

#define _GNU_SOURCE /* memmem */
#include "cutecontainer/crypt/pipe.h"
#include "cutecontainer/crypt/x25519kem.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0, total = 0;
#define CHECK(name, cond) do { \
    total++; \
    if (!(cond)) { printf("  [FAIL] %s\n", name); fails++; } \
    else printf("  [PASS] %s\n", name); \
} while (0)

int main(void) {
    uint8_t pk[CC_X25519KEM_PK_LEN], sk[CC_X25519KEM_SK_LEN];
    CHECK("keygen ok", cc_x25519kem_keygen(pk, sk) == 0);

    const char *msg = "cutecontainer pipe round-trip, end to end";
    size_t msg_len = strlen(msg);

    cc_pipe *enc = cc_pipe_encrypt_new(pk);
    CHECK("encrypt pipe created", enc != NULL);
    uint8_t *ct = NULL; size_t ct_len = 0;
    CHECK("encrypt ok", cc_pipe_encrypt(enc, (const uint8_t *)msg, msg_len, &ct, &ct_len) == 0);
    cc_pipe_free(enc);

    CHECK("header shape: magic", ct && memcmp(ct, CC_PIPE_MAGIC, 4) == 0);
    CHECK("header shape: version", ct && ct[4] == CC_PIPE_VERSION);
    CHECK("ciphertext does not contain the plaintext in the clear",
          ct && memmem(ct, ct_len, msg, msg_len) == NULL);

    cc_pipe *dec = cc_pipe_decrypt_new(sk);
    CHECK("decrypt pipe created", dec != NULL);
    uint8_t *pt = NULL; size_t pt_len = 0;
    CHECK("decrypt ok", cc_pipe_decrypt(dec, ct, ct_len, &pt, &pt_len) == 0);
    cc_pipe_free(dec);

    CHECK("round-trip recovers the original message",
          pt && pt_len == msg_len && memcmp(pt, msg, msg_len) == 0);

    /* the wrong secret key must not decrypt */
    uint8_t pk2[CC_X25519KEM_PK_LEN], sk2[CC_X25519KEM_SK_LEN];
    CHECK("second keygen ok", cc_x25519kem_keygen(pk2, sk2) == 0);
    cc_pipe *wrong = cc_pipe_decrypt_new(sk2);
    uint8_t *pt_wrong = NULL; size_t pt_wrong_len = 0;
    int rc = cc_pipe_decrypt(wrong, ct, ct_len, &pt_wrong, &pt_wrong_len);
    cc_pipe_free(wrong);
    CHECK("wrong secret key is rejected", rc != 0);

    /* a tampered ciphertext (AEAD tag region) must not decrypt */
    uint8_t *tampered = malloc(ct_len);
    memcpy(tampered, ct, ct_len);
    tampered[ct_len - 1] ^= 1;
    cc_pipe *dec2 = cc_pipe_decrypt_new(sk);
    uint8_t *pt_tampered = NULL; size_t pt_tampered_len = 0;
    rc = cc_pipe_decrypt(dec2, tampered, ct_len, &pt_tampered, &pt_tampered_len);
    cc_pipe_free(dec2);
    CHECK("tampered ciphertext is rejected", rc != 0);

    free(tampered);
    if (ct) cc_pipe_free_buf(ct);
    if (pt) cc_pipe_free_buf(pt);
    if (pt_wrong) cc_pipe_free_buf(pt_wrong);
    if (pt_tampered) cc_pipe_free_buf(pt_tampered);

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
