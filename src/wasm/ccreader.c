/*
 * ccreader.c — Emscripten WASM shim for reading .cute containers in the browser.
 *
 * Supports two on-disk shapes, both single-payload:
 *
 *   1. Unified container  (CUTE magic, version >= 0x05)  -> cc_container_open()
 *        RAW / PRESS(compressed) payloads, optional ML-KEM encryption layer.
 *   2. depo password lock (CUTE magic, version 0x02..0x04) -> minimal in-memory
 *        AES-256-GCM decrypt using the depo simple (non-fused/non-container)
 *        format. Locked until ccr_unlock(pw) derives the key.
 *
 * The full depo do_decrypt() path in src/depo/depo.c is file-driven and drags
 * in pthreads / Security.framework / mmap, so the simple-password decrypt is
 * re-implemented here on top of the portable primitives (cutehash + aes256).
 *
 * A .cute is ALWAYS single-payload here: we expose exactly ONE entry.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "cutecontainer/container.h"
#include "cutecontainer/crypt/aes256.h"
#include "cutecontainer/crypt/cutehash.h"

#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#else
#define EMSCRIPTEN_KEEPALIVE
#endif

/* ---- depo v4 header layout (mirrors src/depo/depo.c) ---- */
#define D_HDR_MAGIC        0
#define D_HDR_VERSION      4
#define D_HDR_FLAGS        5
#define D_HDR_SALT         6      /* 32 */
#define D_HDR_NONCE        38     /* 12 */
#define D_HDR_FUSES_REM    72     /* 2  (mutable, zeroed in AAD) */
#define D_HDR_FUSE_TIP     74     /* 32 (mutable, zeroed in AAD) */
#define D_HDR_NAMESPACE    106    /* 32 */
#define D_HDR_KDF_ROUNDS   138    /* 4  */
#define D_HDR_HEARTBEAT    174    /* 4  (mutable, zeroed in AAD) */
#define D_HDR_VAULT_SIZE   210    /* 4  */
#define D_HDR_PAYLOAD_SIZE 214    /* 4  */
#define D_HDR_LEDGER_COUNT 218    /* 2  (mutable, zeroed in AAD) */
#define D_HDR_SIZE         220

#define D_FLAG_FOLDER      0x01
#define D_FLAG_TIMED       0x02
#define D_FLAG_DELAYED     0x04
#define D_FLAG_FUSED       0x08
#define D_FLAG_PURGE       0x10
#define D_FLAG_CONTAINER   0x20
#define D_FLAG_KEYCHAIN    0x40
#define D_FLAG_REMOTE_FUSE 0x80

#define D_SALT_LEN 32
#define D_NS_LEN   32

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ---- depo KDF (mirrors derive_key() simple, no fuse_tip) ---- */
static void depo_derive_key(const char *pw, size_t pw_len,
                            const uint8_t *salt, const uint8_t *ns,
                            uint32_t rounds, uint8_t key[CC_AES256_KEY_LEN]) {
    size_t ikm_len = D_SALT_LEN + D_NS_LEN + pw_len;
    uint8_t *ikm = (uint8_t *)malloc(ikm_len ? ikm_len : 1);
    size_t off = 0;
    memcpy(ikm + off, salt, D_SALT_LEN); off += D_SALT_LEN;
    memcpy(ikm + off, ns, D_NS_LEN);     off += D_NS_LEN;
    if (pw_len) memcpy(ikm + off, pw, pw_len);

    uint8_t ikm_hash[CC_CUTE_HASH_LEN];
    cc_cute_hash(ikm, ikm_len, ikm_hash);
    memset(ikm, 0, ikm_len);
    free(ikm);

    uint8_t ns_even[CC_CUTE_NS_LEN], ns_odd[CC_CUTE_NS_LEN];
    cc_cute_namespace(ns_even, "cutecrypt.kdf.even", 18);
    cc_cute_namespace(ns_odd,  "cutecrypt.kdf.odd",  17);

    uint8_t state[CC_CUTE_HASH_LEN];
    memcpy(state, ikm_hash, CC_CUTE_HASH_LEN);
    for (uint32_t i = 0; i < rounds; i++) {
        uint8_t *twin = (i & 1) ? ns_odd : ns_even;
        cc_cute_compress(twin, state, ikm_hash, (uint64_t)i, CC_CUTE_MODE_KDF, state);
    }
    memcpy(key, state, CC_AES256_KEY_LEN);
    memset(state, 0, sizeof(state));
    memset(ikm_hash, 0, sizeof(ikm_hash));
}

/* ---- AAD prep (mirrors prepare_aad()): zero mutable fields ---- */
static void depo_prepare_aad(uint8_t aad[D_HDR_SIZE], const uint8_t *hdr) {
    memcpy(aad, hdr, D_HDR_SIZE);
    memset(aad + D_HDR_FUSES_REM, 0, 2);
    memset(aad + D_HDR_FUSE_TIP, 0, 32);
    memset(aad + D_HDR_HEARTBEAT, 0, 4);
    memset(aad + D_HDR_LEDGER_COUNT, 0, 2);
}

/*
 * Decrypt a simple depo container in memory.
 * Returns: 0 ok, -1 unsupported/format, -2 wrong password (auth fail).
 */
static int depo_simple_decrypt(const uint8_t *data, size_t len,
                               const char *pw, size_t pw_len,
                               uint8_t **out, size_t *out_len) {
    if (len < D_HDR_SIZE || memcmp(data, "CUTE", 4) != 0) return -1;
    uint8_t ver = data[D_HDR_VERSION];
    if (ver < 0x02 || ver > 0x04) return -1;
    uint8_t flags = data[D_HDR_FLAGS];

    /* Only the simple non-fused/non-container/non-remote lock is handled.
     * FOLDER is fine (content is a tar) but everything else needs the
     * full do_decrypt machinery which isn't ported. */
    if (flags & (D_FLAG_FUSED | D_FLAG_CONTAINER | D_FLAG_KEYCHAIN |
                 D_FLAG_REMOTE_FUSE))
        return -1;

    uint32_t vault_size   = rd_u32(data + D_HDR_VAULT_SIZE);
    uint32_t payload_size = rd_u32(data + D_HDR_PAYLOAD_SIZE);
    uint32_t rounds       = rd_u32(data + D_HDR_KDF_ROUNDS);
    const uint8_t *salt   = data + D_HDR_SALT;
    const uint8_t *nonce  = data + D_HDR_NONCE;
    const uint8_t *ns     = data + D_HDR_NAMESPACE;

    size_t bind = (flags & D_FLAG_REMOTE_FUSE) ? 32 : 0; /* excluded above */
    size_t payload_off = D_HDR_SIZE + bind + vault_size;
    if (payload_size < CC_AES256_TAG_LEN) return -1;
    if (payload_off + payload_size > len) return -1;

    uint8_t key[CC_AES256_KEY_LEN];
    depo_derive_key(pw, pw_len, salt, ns, rounds, key);

    uint8_t aad[D_HDR_SIZE];
    depo_prepare_aad(aad, data);

    uint8_t *buf = (uint8_t *)malloc(payload_size);
    if (!buf) { memset(key, 0, sizeof(key)); return -1; }
    memcpy(buf, data + payload_off, payload_size);

    cc_aes256_ctx *ctx = cc_aes256_init(key);
    memset(key, 0, sizeof(key));
    if (!ctx) { free(buf); return -1; }
    int rc = cc_aes256_decrypt(ctx, nonce, aad, D_HDR_SIZE, buf, payload_size);
    cc_aes256_free(ctx);
    if (rc != 0) { free(buf); return -2; }

    *out = buf;
    *out_len = (size_t)payload_size - CC_AES256_TAG_LEN;
    return 0;
}

/* ---- handle table ---- */
#define MAX_HANDLES 64

typedef struct {
    int used;
    int format;          /* 0 = unified container, 1 = depo password */
    int locked;
    cc_container *cont;  /* unified only */
    uint8_t *plain;      /* payload bytes (unified: borrowed from cont; depo: owned) */
    size_t   plain_len;
    int      owns_plain;
    uint8_t *raw;        /* copy of the file bytes (depo needs it for unlock) */
    size_t   raw_len;
    char     name[512];
} ccr_handle;

static ccr_handle g_handles[MAX_HANDLES];

static ccr_handle *hp(int h) {
    if (h < 1 || h > MAX_HANDLES) return NULL;
    ccr_handle *e = &g_handles[h - 1];
    return e->used ? e : NULL;
}

/* derive a display name from unified-container meta, else fallback */
static void derive_name(ccr_handle *e) {
    strcpy(e->name, "payload");
    if (e->format != 0 || !e->cont) return;
    size_t ms = 0;
    const void *meta = cc_container_meta(e->cont, &ms);
    if (meta && ms > 0 && ms < sizeof(e->name)) {
        /* accept only printable single-line text as a name */
        const uint8_t *m = (const uint8_t *)meta;
        int ok = 1;
        for (size_t i = 0; i < ms; i++) {
            if (m[i] == 0) { ms = i; break; }
            if (m[i] < 0x20 || m[i] > 0x7e) { ok = 0; break; }
        }
        if (ok && ms > 0) { memcpy(e->name, meta, ms); e->name[ms] = 0; }
    }
}

EMSCRIPTEN_KEEPALIVE
int ccr_open(const uint8_t *data, size_t len) {
    if (!data || len < 6) return 0;
    int slot = -1;
    for (int i = 0; i < MAX_HANDLES; i++)
        if (!g_handles[i].used) { slot = i; break; }
    if (slot < 0) return 0;
    ccr_handle *e = &g_handles[slot];
    memset(e, 0, sizeof(*e));

    int is_cute = (memcmp(data, "CUTE", 4) == 0);
    uint8_t ver = is_cute ? data[4] : 0;

    if (is_cute && ver >= 0x02 && ver <= 0x04) {
        /* depo password container */
        e->format = 1;
        e->locked = 1;
        e->raw = (uint8_t *)malloc(len);
        if (!e->raw) return 0;
        memcpy(e->raw, data, len);
        e->raw_len = len;
        e->used = 1;
        strcpy(e->name, "payload");
        return slot + 1;
    }

    /* unified container (or legacy PRSS/CFSP) */
    cc_container *c = cc_container_open(data, len);
    if (!c) return 0;
    e->format = 0;
    e->cont = c;
    uint16_t layers = cc_container_layers(c);
    size_t psz = 0;
    const void *pl = cc_container_payload(c, &psz);
    if ((layers & CC_LAYER_ENCRYPTED) && (pl == NULL || psz == 0)) {
        /* encrypted ML-KEM layer with no key -> locked (password can't help) */
        e->locked = 1;
    } else {
        e->locked = 0;
        e->plain = (uint8_t *)pl;
        e->plain_len = psz;
        e->owns_plain = 0;
    }
    e->used = 1;
    derive_name(e);
    return slot + 1;
}

EMSCRIPTEN_KEEPALIVE
int ccr_is_locked(int h) {
    ccr_handle *e = hp(h);
    return e ? e->locked : 1;
}

EMSCRIPTEN_KEEPALIVE
int ccr_unlock(int h, const char *pw, size_t pwlen) {
    ccr_handle *e = hp(h);
    if (!e) return -1;
    if (!e->locked) return 0;
    if (e->format != 1) return -1; /* only depo password unlock supported */
    uint8_t *out = NULL; size_t out_len = 0;
    int rc = depo_simple_decrypt(e->raw, e->raw_len, pw ? pw : "", pwlen,
                                 &out, &out_len);
    if (rc != 0) return rc; /* -2 wrong password, -1 unsupported */
    if (e->owns_plain && e->plain) free(e->plain);
    e->plain = out;
    e->plain_len = out_len;
    e->owns_plain = 1;
    e->locked = 0;
    return 0;
}

EMSCRIPTEN_KEEPALIVE
int ccr_count(int h) {
    ccr_handle *e = hp(h);
    if (!e) return -1;
    if (e->locked) return -1;
    return 1; /* single-payload */
}

EMSCRIPTEN_KEEPALIVE
const char *ccr_name(int h, int i) {
    ccr_handle *e = hp(h);
    if (!e || i != 0) return "";
    return e->name;
}

EMSCRIPTEN_KEEPALIVE
double ccr_size(int h, int i) {
    ccr_handle *e = hp(h);
    if (!e || i != 0) return 0;
    if (e->locked) {
        /* size not known until unlocked */
        return 0;
    }
    return (double)e->plain_len;
}

EMSCRIPTEN_KEEPALIVE
int ccr_is_dir(int h, int i) {
    (void)h; (void)i;
    return 0; /* single-payload is always a file */
}

EMSCRIPTEN_KEEPALIVE
uint8_t *ccr_extract(int h, int i, size_t *out_len) {
    if (out_len) *out_len = 0;
    ccr_handle *e = hp(h);
    if (!e || i != 0 || e->locked || !e->plain) return NULL;
    uint8_t *buf = (uint8_t *)malloc(e->plain_len ? e->plain_len : 1);
    if (!buf) return NULL;
    memcpy(buf, e->plain, e->plain_len);
    if (out_len) *out_len = e->plain_len;
    return buf;
}

EMSCRIPTEN_KEEPALIVE
void ccr_free(void *p) { free(p); }

EMSCRIPTEN_KEEPALIVE
void ccr_close(int h) {
    ccr_handle *e = hp(h);
    if (!e) return;
    if (e->cont) cc_container_destroy(e->cont);
    if (e->owns_plain && e->plain) free(e->plain);
    if (e->raw) free(e->raw);
    memset(e, 0, sizeof(*e));
}
