#include "cutecontainer/crypt/x25519kem.h"
#include "cutecontainer/crypt/curve.h"
#include "cutecontainer/crypt/sha3.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__linux__)
#include <sys/random.h>
#endif

static void randombytes(uint8_t *out, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(out, len);
#elif defined(_WIN32)
    BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
#elif defined(__linux__)
    getrandom(out, len, 0);
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { fread(out, 1, len, f); fclose(f); }
#endif
}

static int is_zero(const uint8_t *p, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) acc |= p[i];
    return acc == 0;
}

static void kdf(const uint8_t shared[32], const uint8_t epk[32],
                const uint8_t pk[32], uint8_t ss[CC_X25519KEM_SS_LEN]) {
    cc_sha3_ctx shake;
    cc_shake256_init(&shake);
    const uint8_t label[] = "cutecrypt-x25519kem-v1";
    cc_shake256_absorb(&shake, label, sizeof(label) - 1);
    cc_shake256_absorb(&shake, shared, 32);
    cc_shake256_absorb(&shake, epk, 32);
    cc_shake256_absorb(&shake, pk, 32);
    cc_shake256_squeeze(&shake, ss, CC_X25519KEM_SS_LEN);
}

int cc_x25519kem_keygen(uint8_t pk[CC_X25519KEM_PK_LEN], uint8_t sk[CC_X25519KEM_SK_LEN]) {
    randombytes(sk, CC_X25519KEM_SK_LEN);
    cc_scalar s;
    memcpy(s.v, sk, 32);
    cc_scalar_clamp(&s);
    cc_point p;
    cc_scalarmult_base(&p, &s);
    memcpy(pk, p.v, 32);
    return 0;
}

int cc_x25519kem_encaps(
    const uint8_t pk[CC_X25519KEM_PK_LEN],
    uint8_t ct[CC_X25519KEM_CT_LEN],
    uint8_t ss[CC_X25519KEM_SS_LEN]
) {
    uint8_t esk[32];
    randombytes(esk, 32);
    cc_scalar es;
    memcpy(es.v, esk, 32);
    cc_scalar_clamp(&es);

    cc_point epk;
    cc_scalarmult_base(&epk, &es);
    memcpy(ct, epk.v, 32);

    cc_point recipient, shared;
    memcpy(recipient.v, pk, 32);
    cc_scalarmult(&shared, &es, &recipient);

    int rc = 0;
    if (is_zero(shared.v, 32)) {
        rc = -1;
    } else {
        kdf(shared.v, ct, pk, ss);
    }

    memset(esk, 0, sizeof(esk));
    memset(&es, 0, sizeof(es));
    memset(&shared, 0, sizeof(shared));
    return rc;
}

int cc_x25519kem_decaps(
    const uint8_t sk[CC_X25519KEM_SK_LEN],
    const uint8_t ct[CC_X25519KEM_CT_LEN],
    uint8_t ss[CC_X25519KEM_SS_LEN]
) {
    cc_scalar s;
    memcpy(s.v, sk, 32);
    cc_scalar_clamp(&s);

    cc_point ephemeral, shared;
    memcpy(ephemeral.v, ct, 32);
    cc_scalarmult(&shared, &s, &ephemeral);

    int rc = 0;
    if (is_zero(shared.v, 32)) {
        rc = -1;
    } else {
        cc_point pk;
        cc_scalarmult_base(&pk, &s);
        kdf(shared.v, ct, pk.v, ss);
    }

    memset(&s, 0, sizeof(s));
    memset(&shared, 0, sizeof(shared));
    return rc;
}
