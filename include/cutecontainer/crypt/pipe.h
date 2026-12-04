#ifndef CUTECONTAINER_CRYPT_PIPE_H
#define CUTECONTAINER_CRYPT_PIPE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * cutecrypt pipe — the high-level encryption pipeline
 *
 * Encrypt:  X25519-ECIES encaps → SHAKE-256 KDF → AES-256-GCM
 * Decrypt:  X25519-ECIES decaps → SHAKE-256 KDF → AES-256-GCM
 *
 * Output format (.cute), version 2:
 *   [4]   magic "CUTE"
 *   [1]   version (0x02)
 *   [1]   flags
 *   [32]  SHA3-256 content hash (pre-encryption integrity)
 *   [32]  X25519 ephemeral public key (the KEM ciphertext)
 *   [12]  AES-GCM nonce
 *   [N]   AES-256-GCM ciphertext (includes 16-byte tag)
 *
 * Version 1 used a Kyber (ML-KEM-768) ciphertext here instead, and is no
 * longer readable: that encaps/decaps never used the recipient's key at
 * all (docs/CUTECONTAINER-HARDENING.md section 2). There is no migration
 * path from a v1 file other than re-encrypting from the plaintext.
 */

#define CC_PIPE_MAGIC       "CUTE"
#define CC_PIPE_VERSION     2
#define CC_PIPE_HEADER_LEN  (4 + 1 + 1 + 32 + 32 + 12)  /* 82 bytes */
#define CC_PIPE_EXT         ".cute"

/* Opaque pipe context */
typedef struct cc_pipe cc_pipe;

/*
 * Create a pipe for encryption.
 * Takes an X25519-ECIES public key (cc_x25519kem_keygen). Returns NULL
 * on failure.
 */
cc_pipe *cc_pipe_encrypt_new(const uint8_t pk[32]);

/*
 * Create a pipe for decryption.
 * Takes an X25519-ECIES secret key. Returns NULL on failure.
 */
cc_pipe *cc_pipe_decrypt_new(const uint8_t sk[32]);

/*
 * Encrypt a buffer. Allocates output.
 * Caller must free `*out` with cc_pipe_free_buf.
 * Returns 0 on success, -1 on error.
 */
int cc_pipe_encrypt(
    cc_pipe *p,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t **out, size_t *out_len
);

/*
 * Decrypt a .cute buffer. Allocates output.
 * Caller must free `*out` with cc_pipe_free_buf.
 * Returns 0 on success, -1 on error (bad format, wrong key, tampered).
 */
int cc_pipe_decrypt(
    cc_pipe *p,
    const uint8_t *data, size_t data_len,
    uint8_t **out, size_t *out_len
);

/*
 * File convenience wrappers.
 * Returns 0 on success, -1 on error.
 */
int cc_pipe_encrypt_file(cc_pipe *p, const char *in_path, const char *out_path);
int cc_pipe_decrypt_file(cc_pipe *p, const char *in_path, const char *out_path);

/* Free a buffer returned by cc_pipe_encrypt / cc_pipe_decrypt. */
void cc_pipe_free_buf(uint8_t *buf);

/* Free the pipe context and zeroize secrets. */
void cc_pipe_free(cc_pipe *p);

#ifdef __cplusplus
}
#endif

#endif /* CUTECONTAINER_CRYPT_PIPE_H */
