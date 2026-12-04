/*
 * test_curve25519.c — RFC 7748 §6.1 known-answer tests for curve.c / its asm.
 *
 * Nothing else in this tree exercised cc_fe_* or cc_scalarmult{,_base}
 * before this: they are the foundation for the X25519 KEM and Schnorr
 * signature planned in docs/CUTECONTAINER-HARDENING.md, so they get
 * checked against the standard's own vectors first.
 *
 * Only the §6.1 Alice/Bob key-exchange vectors are used here, not §5.2's
 * iterated (1/1000-round) vectors: those could not be independently
 * confirmed byte-for-byte while writing this, and a wrong "known answer"
 * is worse than none — it can mask a real bug or fail correct code.
 */

#include "cutecontainer/crypt/curve.h"
#include <stdio.h>
#include <string.h>

static int fails = 0, total = 0;

static void from_hex(uint8_t out[32], const char *hex) {
    for (int i = 0; i < 32; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static void check(const char *name, const uint8_t got[32], const char *expect_hex) {
    uint8_t expect[32];
    from_hex(expect, expect_hex);
    total++;
    if (memcmp(got, expect, 32) != 0) {
        printf("  [FAIL] %s\n", name);
        fails++;
    } else {
        printf("  [PASS] %s\n", name);
    }
}

/* RFC 7748 §5.2, X25519(scalar, u): clamp the scalar, then multiply u. */
static void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]) {
    cc_scalar s;
    memcpy(s.v, scalar, 32);
    cc_scalar_clamp(&s);
    cc_point p;
    memcpy(p.v, u, 32);
    cc_point r;
    cc_scalarmult(&r, &s, &p);
    memcpy(out, r.v, 32);
}

static void x25519_base(uint8_t out[32], const uint8_t scalar[32]) {
    cc_scalar s;
    memcpy(s.v, scalar, 32);
    cc_scalar_clamp(&s);
    cc_point r;
    cc_scalarmult_base(&r, &s);
    memcpy(out, r.v, 32);
}

int main(void) {
    /* ---- Alice/Bob key exchange, RFC 7748 §6.1 ---- */
    uint8_t alice_priv[32], bob_priv[32], out[32];

    from_hex(alice_priv, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    x25519_base(out, alice_priv);
    check("Alice's public key = X25519(a, 9)", out,
          "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");

    from_hex(bob_priv, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    x25519_base(out, bob_priv);
    check("Bob's public key = X25519(b, 9)", out,
          "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

    uint8_t alice_pub[32], bob_pub[32];
    x25519_base(alice_pub, alice_priv);
    x25519_base(bob_pub, bob_priv);

    uint8_t shared_from_alice[32], shared_from_bob[32];
    x25519(shared_from_alice, bob_priv, alice_pub);   /* X25519(b, A) */
    x25519(shared_from_bob, alice_priv, bob_pub);     /* X25519(a, B) */

    check("X25519(b, X25519(a, 9)) == shared secret K", shared_from_alice,
          "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    check("X25519(a, X25519(b, 9)) == shared secret K", shared_from_bob,
          "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    total++;
    if (memcmp(shared_from_alice, shared_from_bob, 32) == 0) {
        printf("  [PASS] both sides of the exchange agree\n");
    } else {
        printf("  [FAIL] both sides of the exchange agree\n");
        fails++;
    }

    printf("\n  %d/%d passed%s\n", total - fails, total, fails ? " (FAILED)" : "");
    return fails ? 1 : 0;
}
