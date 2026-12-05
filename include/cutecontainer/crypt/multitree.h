#ifndef CUTECONTAINER_CRYPT_MULTITREE_H
#define CUTECONTAINER_CRYPT_MULTITREE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * multitree.h — a two-layer, lazily-built hash-tree signature scheme,
 * built on ed25519.h's Schnorr primitive (docs/CUTECONTAINER-HARDENING.md
 * section 4, component 2). This is what cascade.c's epoch signing moves
 * to: a standard XMSS^MT-style multi-tree, not a novel construction.
 *
 * Why two layers: a single flat tree over every epoch (depth 32, for
 * ~4B epochs) needs either ~100GB of leaf material up front or a full
 * incremental-traversal subsystem to avoid it — neither is a small
 * build. Splitting into a small layer-0 "top" tree (D0 leaves, built
 * once at keygen) and a layer-1 "section" tree per top leaf (D1 leaves,
 * built lazily the first time any epoch in that section is signed)
 * avoids materializing all top*section leaves at once, at either end.
 *
 * This build uses small depths (D0=D1=8, 256 epochs per section, 65536
 * epochs total) to prove the mechanism before committing to the full
 * ~4B-epoch parameters — "smaller depths first, to de-risk."
 *
 * Each layer's leaf secret is derived deterministically from a master
 * seed via a keyed PRF (ed25519.h's SHAKE-256-based scalar derivation),
 * so no leaf needs to be stored — any leaf is re-derivable from the
 * seed and its (layer, index) coordinates alone. Schnorr keys don't
 * degrade under reuse the way one-time WOTS/Lamport keys do, so each
 * leaf key can safely sign more than once.
 *
 * A layer-0 leaf doesn't sign messages directly — it signs the root of
 * its layer-1 section tree (a "link signature"), certifying that
 * section's 256 leaf keys as genuinely part of this key. A full
 * signature therefore carries: the layer-0 leaf's pubkey + Merkle path
 * to the top root, its link signature over the section root, and the
 * layer-1 leaf's pubkey + Merkle path to that section root + its
 * signature over the actual message.
 */

#define CC_MT_D0            8
#define CC_MT_D1            8
#define CC_MT_TOP_LEAVES    (1u << CC_MT_D0)   /* 256 */
#define CC_MT_SECTION_LEAVES (1u << CC_MT_D1)  /* 256 */
#define CC_MT_MAX_EPOCH     (CC_MT_TOP_LEAVES * CC_MT_SECTION_LEAVES) /* 65536 */

#define CC_MT_SEED_LEN 32
#define CC_MT_NAMESPACE_LEN 32

/* The full signing key: a master seed plus the (cheap at this depth)
 * precomputed layer-0 leaf hashes and top root. Lazily caches at most
 * one built layer-1 section at a time — sufficient for sequential
 * signing within a section; a cache miss just rebuilds that section
 * (256 leaf keys, cheap at this depth). */
typedef struct {
    uint8_t  seed[CC_MT_SEED_LEN];
    uint8_t  namespace[CC_MT_NAMESPACE_LEN];
    uint8_t  top_leaf_hash[CC_MT_TOP_LEAVES][32];
    uint8_t  top_root[32];
    int      section_cached;
    uint32_t cached_section;
    uint8_t  section_leaf_hash[CC_MT_SECTION_LEAVES][32];
    uint8_t  section_root[32];
} cc_mt_key;

/* The public half: namespace + top root only. */
typedef struct {
    uint8_t namespace[CC_MT_NAMESPACE_LEN];
    uint8_t top_root[32];
} cc_mt_pubkey;

typedef struct {
    uint32_t epoch;
    uint8_t  pk0[32];
    uint8_t  path0[CC_MT_D0][32];
    uint8_t  link_sig[64];
    uint8_t  section_root[32];
    uint8_t  pk1[32];
    uint8_t  path1[CC_MT_D1][32];
    uint8_t  msg_sig[64];
} cc_mt_sig;

/* Build the key: derives and hashes all CC_MT_TOP_LEAVES layer-0 leaf
 * keys (cheap at D0=8) and their Merkle root — the public key. */
int cc_mt_keygen(cc_mt_key *key, const uint8_t seed[CC_MT_SEED_LEN],
                 const char *namespace_str);

void cc_mt_pubkey_from(cc_mt_pubkey *pub, const cc_mt_key *key);

/* Sign msg at the given epoch (0..CC_MT_MAX_EPOCH-1). Builds (or reuses
 * the cached) layer-1 section tree for epoch's section. */
int cc_mt_sign(cc_mt_sig *sig, const uint8_t *msg, size_t len,
              cc_mt_key *key, uint32_t epoch);

/* Verify: checks both Merkle paths, the link signature, and the
 * message signature. Needs only the public key — no master seed, no
 * rebuilt tree. Returns 0 if valid, -1 otherwise. */
int cc_mt_verify(const cc_mt_sig *sig, const uint8_t *msg, size_t len,
                 const cc_mt_pubkey *pub);

/* Fixed-size wire encoding of cc_mt_sig (no struct padding/alignment
 * assumptions — a flat byte layout, epoch as 4 little-endian bytes,
 * every other field already a byte array). */
#define CC_MT_SIG_WIRE_LEN (4 + 32 + 32*CC_MT_D0 + 64 + 32 + 32 + 32*CC_MT_D1 + 64)

void cc_mt_sig_pack(uint8_t out[CC_MT_SIG_WIRE_LEN], const cc_mt_sig *sig);
int cc_mt_sig_unpack(cc_mt_sig *sig, const uint8_t in[CC_MT_SIG_WIRE_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* CUTECONTAINER_CRYPT_MULTITREE_H */
