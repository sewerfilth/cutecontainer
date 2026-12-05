/*
 * multitree.c — see multitree.h. Standard XMSS^MT-style two-layer
 * hash-tree, Schnorr leaves (via ed25519.h), SHA3-256 for all tree
 * hashing and leaf derivation domain separation.
 */

#include "cutecontainer/crypt/multitree.h"
#include "cutecontainer/crypt/ed25519.h"
#include "cutecontainer/crypt/sha3.h"
#include <string.h>

static void put_u32be(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)v;
}

/* Deterministic leaf scalar: SHAKE-256(seed || ns || layer_tag || index),
 * reduced mod L by ed25519's own scalar_from_seed. Any leaf is
 * re-derivable from (seed, ns, layer, index) alone — nothing per-leaf
 * needs to be stored. */
static void leaf_scalar(uint8_t out[32], const uint8_t seed[32],
                        const uint8_t ns[32], const char *layer_tag,
                        uint32_t i0, uint32_t i1 /* -1 for layer 0 */) {
    uint8_t buf[32 + 32 + 2 + 4 + 4];
    size_t off = 0;
    memcpy(buf + off, seed, 32); off += 32;
    memcpy(buf + off, ns, 32); off += 32;
    buf[off++] = (uint8_t)layer_tag[0];
    buf[off++] = (uint8_t)layer_tag[1];
    put_u32be(buf + off, i0); off += 4;
    put_u32be(buf + off, i1); off += 4;
    cc_ed25519_scalar_from_seed(buf, off, out);
    memset(buf, 0, sizeof(buf));
}

static void leaf_hash(uint8_t out[32], const char *tag, const uint8_t pk[32]) {
    cc_sha3_ctx sha;
    cc_sha3_256_init(&sha);
    cc_sha3_256_update(&sha, (const uint8_t *)tag, 2);
    cc_sha3_256_update(&sha, pk, 32);
    cc_sha3_256_final(&sha, out);
}

static void node_hash(uint8_t out[32], const uint8_t left[32], const uint8_t right[32]) {
    cc_sha3_ctx sha;
    cc_sha3_256_init(&sha);
    const uint8_t tag[] = "mt-node";
    cc_sha3_256_update(&sha, tag, sizeof(tag) - 1);
    cc_sha3_256_update(&sha, left, 32);
    cc_sha3_256_update(&sha, right, 32);
    cc_sha3_256_final(&sha, out);
}

/* Build a Merkle tree over n=2^depth leaf hashes; emits the root and,
 * for leaf idx, its authentication path (one sibling hash per level,
 * leaf-to-root order). */
static void merkle_build_and_path(uint8_t leaves[][32], unsigned n, unsigned idx,
                                  unsigned depth, uint8_t root[32],
                                  uint8_t path[][32]) {
    uint8_t cur[256][32];
    memcpy(cur, leaves, (size_t)n * 32);
    unsigned level_idx = idx;
    for (unsigned level = 0; level < depth; level++) {
        unsigned sib = level_idx ^ 1u;
        memcpy(path[level], cur[sib], 32);
        unsigned half = n >> 1;
        uint8_t next[256][32];
        for (unsigned k = 0; k < half; k++) {
            const uint8_t *l = cur[2*k];
            const uint8_t *r = cur[2*k + 1];
            node_hash(next[k], l, r);
        }
        memcpy(cur, next, (size_t)half * 32);
        n = half;
        level_idx >>= 1;
    }
    memcpy(root, cur[0], 32);
}

static void merkle_root_from_path(uint8_t root[32], const uint8_t leaf[32],
                                  unsigned idx, unsigned depth,
                                  const uint8_t path[][32]) {
    uint8_t cur[32];
    memcpy(cur, leaf, 32);
    for (unsigned level = 0; level < depth; level++) {
        uint8_t next[32];
        if (idx & 1) node_hash(next, path[level], cur);
        else         node_hash(next, cur, path[level]);
        memcpy(cur, next, 32);
        idx >>= 1;
    }
    memcpy(root, cur, 32);
}

static void build_top_leaves(cc_mt_key *key) {
    for (uint32_t i = 0; i < CC_MT_TOP_LEAVES; i++) {
        uint8_t sk[32], pk[32];
        leaf_scalar(sk, key->seed, key->namespace, "L0", i, 0xFFFFFFFFu);
        cc_ed25519_scalarmult_base(sk, pk);
        leaf_hash(key->top_leaf_hash[i], "l0", pk);
        memset(sk, 0, 32);
    }
}

static void build_section(cc_mt_key *key, uint32_t section) {
    for (uint32_t j = 0; j < CC_MT_SECTION_LEAVES; j++) {
        uint8_t sk[32], pk[32];
        leaf_scalar(sk, key->seed, key->namespace, "L1", section, j);
        cc_ed25519_scalarmult_base(sk, pk);
        leaf_hash(key->section_leaf_hash[j], "l1", pk);
        memset(sk, 0, 32);
    }
    uint8_t scratch_path[CC_MT_D1][32];
    merkle_build_and_path(key->section_leaf_hash, CC_MT_SECTION_LEAVES, 0,
                         CC_MT_D1, key->section_root, scratch_path);
    key->section_cached = 1;
    key->cached_section = section;
}

int cc_mt_keygen(cc_mt_key *key, const uint8_t seed[CC_MT_SEED_LEN],
                 const char *namespace_str) {
    if (!key || !seed || !namespace_str) return -1;
    memset(key, 0, sizeof(*key));
    memcpy(key->seed, seed, CC_MT_SEED_LEN);

    cc_sha3_ctx sha;
    cc_sha3_256_init(&sha);
    cc_sha3_256_update(&sha, (const uint8_t *)namespace_str, strlen(namespace_str));
    uint8_t ns_hash[32];
    cc_sha3_256_final(&sha, ns_hash);
    memcpy(key->namespace, ns_hash, CC_MT_NAMESPACE_LEN);

    build_top_leaves(key);
    uint8_t scratch_path[CC_MT_D0][32];
    merkle_build_and_path(key->top_leaf_hash, CC_MT_TOP_LEAVES, 0, CC_MT_D0,
                         key->top_root, scratch_path);
    return 0;
}

void cc_mt_pubkey_from(cc_mt_pubkey *pub, const cc_mt_key *key) {
    memcpy(pub->namespace, key->namespace, CC_MT_NAMESPACE_LEN);
    memcpy(pub->top_root, key->top_root, 32);
}

int cc_mt_sign(cc_mt_sig *sig, const uint8_t *msg, size_t len,
              cc_mt_key *key, uint32_t epoch) {
    if (!sig || !key || epoch >= CC_MT_MAX_EPOCH) return -1;

    uint32_t section = epoch / CC_MT_SECTION_LEAVES;
    uint32_t leaf_j = epoch % CC_MT_SECTION_LEAVES;

    if (!key->section_cached || key->cached_section != section)
        build_section(key, section);

    sig->epoch = epoch;
    memcpy(sig->section_root, key->section_root, 32);

    /* layer-0 leaf i = section: pubkey + top auth path + link sig over section root */
    uint8_t sk0[32];
    leaf_scalar(sk0, key->seed, key->namespace, "L0", section, 0xFFFFFFFFu);
    cc_ed25519_scalarmult_base(sk0, sig->pk0);
    merkle_build_and_path(key->top_leaf_hash, CC_MT_TOP_LEAVES, section, CC_MT_D0,
                         key->top_root, sig->path0);
    cc_ed25519_sign(sk0, sig->section_root, 32, sig->link_sig);
    memset(sk0, 0, 32);

    /* layer-1 leaf j: pubkey + section auth path + message sig */
    uint8_t sk1[32];
    leaf_scalar(sk1, key->seed, key->namespace, "L1", section, leaf_j);
    cc_ed25519_scalarmult_base(sk1, sig->pk1);
    merkle_build_and_path(key->section_leaf_hash, CC_MT_SECTION_LEAVES, leaf_j,
                         CC_MT_D1, key->section_root, sig->path1);
    cc_ed25519_sign(sk1, msg, len, sig->msg_sig);
    memset(sk1, 0, 32);

    return 0;
}

int cc_mt_verify(const cc_mt_sig *sig, const uint8_t *msg, size_t len,
                 const cc_mt_pubkey *pub) {
    if (!sig || !pub || sig->epoch >= CC_MT_MAX_EPOCH) return -1;

    uint32_t section = sig->epoch / CC_MT_SECTION_LEAVES;
    uint32_t leaf_j = sig->epoch % CC_MT_SECTION_LEAVES;

    /* layer-0: pk0's leaf hash must reconstruct the known top root */
    uint8_t lh0[32];
    leaf_hash(lh0, "l0", sig->pk0);
    uint8_t recomputed_top[32];
    merkle_root_from_path(recomputed_top, lh0, section, CC_MT_D0, sig->path0);
    if (memcmp(recomputed_top, pub->top_root, 32) != 0) return -1;

    /* link signature: pk0 must have signed this section's root */
    if (cc_ed25519_verify(sig->pk0, sig->section_root, 32, sig->link_sig) != 0) return -1;

    /* layer-1: pk1's leaf hash must reconstruct the (now-authenticated) section root */
    uint8_t lh1[32];
    leaf_hash(lh1, "l1", sig->pk1);
    uint8_t recomputed_section[32];
    merkle_root_from_path(recomputed_section, lh1, leaf_j, CC_MT_D1, sig->path1);
    if (memcmp(recomputed_section, sig->section_root, 32) != 0) return -1;

    /* message signature under pk1 */
    if (cc_ed25519_verify(sig->pk1, msg, len, sig->msg_sig) != 0) return -1;

    return 0;
}

void cc_mt_sig_pack(uint8_t out[CC_MT_SIG_WIRE_LEN], const cc_mt_sig *sig) {
    uint8_t *p = out;
    put_u32be(p, sig->epoch); p += 4;
    memcpy(p, sig->pk0, 32); p += 32;
    for (int i = 0; i < CC_MT_D0; i++) { memcpy(p, sig->path0[i], 32); p += 32; }
    memcpy(p, sig->link_sig, 64); p += 64;
    memcpy(p, sig->section_root, 32); p += 32;
    memcpy(p, sig->pk1, 32); p += 32;
    for (int i = 0; i < CC_MT_D1; i++) { memcpy(p, sig->path1[i], 32); p += 32; }
    memcpy(p, sig->msg_sig, 64); p += 64;
}

int cc_mt_sig_unpack(cc_mt_sig *sig, const uint8_t in[CC_MT_SIG_WIRE_LEN]) {
    const uint8_t *p = in;
    sig->epoch = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    p += 4;
    memcpy(sig->pk0, p, 32); p += 32;
    for (int i = 0; i < CC_MT_D0; i++) { memcpy(sig->path0[i], p, 32); p += 32; }
    memcpy(sig->link_sig, p, 64); p += 64;
    memcpy(sig->section_root, p, 32); p += 32;
    memcpy(sig->pk1, p, 32); p += 32;
    for (int i = 0; i < CC_MT_D1; i++) { memcpy(sig->path1[i], p, 32); p += 32; }
    memcpy(sig->msg_sig, p, 64); p += 64;
    return 0;
}
