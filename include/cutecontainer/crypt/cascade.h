#ifndef CUTECONTAINER_CRYPT_CASCADE_H
#define CUTECONTAINER_CRYPT_CASCADE_H

#include <stdint.h>
#include "multitree.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Cascade — time-windowed, epoch-addressed signing key.
 *
 * Previously: two curve points distorted forward each epoch through
 * CuteHash, with the per-epoch signing key derived from those public
 * points alone — meaning anyone holding only the public key could
 * recompute it and forge a signature (docs/CUTECONTAINER-HARDENING.md
 * section 2). That's gone: cc_cascade_key now wraps a real multi-tree
 * Schnorr signing key (crypt/multitree.h) — each epoch's signature
 * requires that epoch's leaf secret scalar, derivable only from the
 * master seed, never from the public key.
 *
 * At the current build's depth (CC_MT_D0=CC_MT_D1=8, see multitree.h —
 * "smaller depths first, to de-risk"), a cascade key supports
 * CC_MT_MAX_EPOCH (65536) epochs before it runs out; scaling that up
 * is a parameter change to multitree.h, not a format change here.
 */

#define CC_CASCADE_SEED_LEN      CC_MT_SEED_LEN
#define CC_CASCADE_NAMESPACE_LEN 32
#define CC_CASCADE_MAX_EPOCH     CC_MT_MAX_EPOCH

typedef struct {
    cc_mt_key mt;
    uint64_t  plotted_at;
    uint32_t  epoch_len;
    uint8_t   namespace[CC_CASCADE_NAMESPACE_LEN]; /* raw namespace string, kept for wire compatibility; multitree hashes its own copy internally */
} cc_cascade_key;

typedef struct {
    cc_mt_pubkey mt;
    uint64_t     plotted_at;
    uint32_t     epoch_len;
    uint8_t      namespace[CC_CASCADE_NAMESPACE_LEN];
} cc_cascade_pubkey;

/* A cascade signature is a full multitree signature. */
typedef cc_mt_sig cc_cascade_sig;
#define CC_CASCADE_SIG_WIRE_LEN CC_MT_SIG_WIRE_LEN

/*
 * Plot a new cascade keypair from a seed.
 *   seed:       32 bytes of entropy
 *   namespace:  context string (e.g. "cutecrypt.file-integrity")
 *   epoch_len:  seconds per cascade epoch (e.g. 3600 for hourly)
 *   now:        current time in seconds since Unix epoch
 */
int cc_cascade_plot(
    cc_cascade_key *key,
    const uint8_t seed[CC_CASCADE_SEED_LEN],
    const char *namespace_str,
    uint32_t epoch_len,
    uint64_t now
);

/* Extract the public key from a full keypair. */
void cc_cascade_pubkey_from(
    cc_cascade_pubkey *pub,
    const cc_cascade_key *key
);

/*
 * Compute which epoch corresponds to a given timestamp.
 */
uint32_t cc_cascade_epoch_for(
    const cc_cascade_key *key,
    uint64_t timestamp
);

/*
 * Sign a message using the cascade key at a given epoch.
 * Returns 0, or -1 if epoch >= CC_CASCADE_MAX_EPOCH.
 */
int cc_cascade_sign(
    cc_cascade_sig *sig,
    const uint8_t *msg, size_t len,
    cc_cascade_key *key,
    uint32_t epoch
);

/*
 * Verify a signature against a cascade public key at a given epoch.
 * Returns 0 on success, -1 on failure.
 */
int cc_cascade_verify(
    const cc_cascade_sig *sig,
    const uint8_t *msg, size_t len,
    const cc_cascade_pubkey *pub,
    uint32_t epoch
);

#ifdef __cplusplus
}
#endif

#endif /* CUTECONTAINER_CRYPT_CASCADE_H */
