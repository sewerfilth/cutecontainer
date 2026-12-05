/*
 * test_token.c — CascadeToken wire format v2, built on the multi-tree
 * signature that replaced the forgeable points-only MAC
 * (docs/CUTECONTAINER-HARDENING.md section 4, component 5 — the wire-
 * format migration).
 */

#include "cutecontainer/crypt/token.h"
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
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 11 + 1);

    cc_cascade_key key;
    CHECK("plot ok", cc_cascade_plot(&key, seed, "cutecrypt.token.test", 3600, 1000) == 0);

    cc_cascade_pubkey pub;
    cc_cascade_pubkey_from(&pub, &key);

    const uint8_t claims[] = "{\"sub\":\"test\"}";
    cc_token token;
    cc_fuse_chain fuses;
    CHECK("token create ok",
          cc_token_create(&token, &fuses, &key, 4, claims, sizeof(claims) - 1, 1000) == 0);
    CHECK("token signature isn't all zero", memcmp(token.signature,
          "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 32) != 0);

    cc_token_status status;
    CHECK("token verify ok", cc_token_verify(&status, &token, &pub, 1000, 0) == 0);
    CHECK("token is valid", status.valid == 1);
    CHECK("token not expired", status.expired == 0);
    CHECK("token not exhausted", status.exhausted == 0);

    /* serialize / deserialize round trip */
    uint8_t buf[8192];
    int n = cc_token_serialize(buf, sizeof(buf), &token);
    CHECK("serialize ok", n > 0);
    CHECK("serialized length matches header+claims+sig",
          (size_t)n == CC_TOKEN_HEADER_LEN + token.claims_len + CC_TOKEN_SIG_LEN);

    cc_token token2;
    CHECK("deserialize ok", cc_token_deserialize(&token2, buf, (size_t)n) == 0);
    CHECK("deserialized claims match", token2.claims_len == token.claims_len &&
          memcmp(token2.claims, token.claims, token.claims_len) == 0);

    cc_token_status status2;
    CHECK("deserialized token verifies", cc_token_verify(&status2, &token2, &pub, 1000, 0) == 0);
    CHECK("deserialized token is valid", status2.valid == 1);

    /* forgery: tamper the signature bytes — this is exactly the
     * break the old cascade MAC had (forgeable from the public key
     * alone); the new signature must reject a bit flip */
    cc_token forged;
    memcpy(&forged, &token, sizeof(forged));
    forged.signature[100] ^= 0x01;
    cc_token_status fstatus;
    cc_token_verify(&fstatus, &forged, &pub, 1000, 0);
    CHECK("verify rejects a tampered signature", fstatus.valid == 0);

    /* tamper a claim after signing — must invalidate */
    cc_token forged2;
    memcpy(&forged2, &token, sizeof(forged2));
    uint8_t tampered_claims[sizeof(claims) - 1];
    memcpy(tampered_claims, claims, sizeof(claims) - 1);
    tampered_claims[0] ^= 0x01;
    forged2.claims = tampered_claims;
    cc_token_status fstatus2;
    cc_token_verify(&fstatus2, &forged2, &pub, 1000, 0);
    CHECK("verify rejects tampered claims", fstatus2.valid == 0);

    /* expiry: well past the window */
    cc_token_status expired_status;
    cc_token_verify(&expired_status, &token, &pub, 1000 + 100 * 3600, 0);
    CHECK("token expires outside its epoch window", expired_status.expired == 1);
    CHECK("expired token is not valid", expired_status.valid == 0);

    /* a signature from a different cascade key must not verify under this pubkey */
    uint8_t other_seed[32];
    memcpy(other_seed, seed, 32);
    other_seed[0] ^= 0xFF;
    cc_cascade_key other_key;
    cc_cascade_plot(&other_key, other_seed, "cutecrypt.token.test", 3600, 1000);
    cc_token other_token;
    cc_fuse_chain other_fuses;
    cc_token_create(&other_token, &other_fuses, &other_key, 4, claims, sizeof(claims) - 1, 1000);
    cc_token_status cross_status;
    cc_token_verify(&cross_status, &other_token, &pub, 1000, 0);
    CHECK("verify rejects a different key's token under this pubkey", cross_status.valid == 0);

    cc_fuse_free(&fuses);
    cc_fuse_free(&other_fuses);
    cc_token_free(&token);
    cc_token_free(&token2);

    printf("\n%d/%d checks passed\n", total - fails, total);
    return fails ? 1 : 0;
}
