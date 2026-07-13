/*
 * test_fuse_refresh.c — fuse-box re-key (refresh) round-trip.
 *
 * Proves depo_fuse_refresh() re-keys the payload correctly rather than
 * corrupting it: after refresh a fuse-box container still decrypts to the
 * exact original plaintext, the fuse count is refilled, and the operation is
 * gated on both the refresh key (authorization) and the master password
 * (the re-key).
 */

#include "cutecontainer/depo.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *MASTER  = "master-pass-123";
static const char *REFRESH = "refresh-key-abc";

static const uint8_t PLAIN[] =
    "the coordinates are 47.6062 N, 122.3321 W — do not share this line";
static const size_t PLAIN_LEN = sizeof(PLAIN) - 1;

/* write plaintext to a fresh temp file, return malloc'd path */
static char *mk_plain_file(void)
{
    static char path[4096];
    snprintf(path, sizeof(path), "/tmp/ccfuse_pt.XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) return NULL;
    if (write(fd, PLAIN, PLAIN_LEN) != (ssize_t)PLAIN_LEN) { close(fd); return NULL; }
    close(fd);
    return path;
}

static int lock_fusebox(const char *in, const char *out, uint16_t fuses)
{
    depo_opts o = depo_opts_default();
    o.password    = MASTER;
    o.headless    = 1;
    o.verbose     = 0;
    o.fuses       = fuses;
    o.fuse_box    = 1;
    o.refresh_key = REFRESH;
    o.force       = 1;
    o.output_path = out;
    return depo_encrypt_file(in, out, &o);
}

/* decrypt (burns one fuse); return 0 and set *ok=1 if plaintext matches */
static int unlock_check(const char *cute, int *ok)
{
    char out[4096];
    snprintf(out, sizeof(out), "/tmp/ccfuse_out.XXXXXX");
    int fd = mkstemp(out);
    if (fd < 0) return -1;
    close(fd);

    depo_opts o = depo_opts_default();
    o.password = MASTER;
    o.headless = 1;
    o.output_path = out;
    o.force = 1;
    int rc = depo_decrypt_file(cute, out, &o);
    *ok = 0;
    if (rc == 0) {
        FILE *f = fopen(out, "rb");
        if (f) {
            uint8_t buf[512]; size_t n = fread(buf, 1, sizeof(buf), f);
            fclose(f);
            if (n == PLAIN_LEN && memcmp(buf, PLAIN, PLAIN_LEN) == 0) *ok = 1;
        }
    }
    unlink(out);
    return rc;
}

int main(void)
{
    int failures = 0;
    char cute[4096];
    snprintf(cute, sizeof(cute), "/tmp/ccfuse_ct.XXXXXX");
    int fd = mkstemp(cute); if (fd >= 0) close(fd);

    char *pt = mk_plain_file();
    if (!pt) { printf("FAIL (mk plaintext)\n"); return 1; }

    printf("fuse refresh:\n");

    /* Lock a fuse-box container with 2 fuses, burn 1 (1 remaining). */
    printf("  lock fuse-box (2 fuses) ... ");
    if (lock_fusebox(pt, cute, 2) != 0) { printf("FAIL\n"); unlink(pt); return 1; }
    printf("OK\n");

    int ok = 0;
    printf("  unlock #1 (burn a fuse) ... ");
    if (unlock_check(cute, &ok) != 0 || !ok) { printf("FAIL\n"); failures++; }
    else printf("OK\n");

    /* Wrong refresh key must be rejected (no re-key). */
    printf("  refresh with WRONG refresh key rejected ... ");
    if (depo_fuse_refresh(cute, MASTER, "not-the-refresh-key", 0) == 0) {
        printf("FAIL (accepted)\n"); failures++;
    } else printf("OK\n");

    /* Wrong master password must fail the re-key (cannot decrypt). */
    printf("  refresh with WRONG master password fails ... ");
    if (depo_fuse_refresh(cute, "wrong-master", REFRESH, 0) == 0) {
        printf("FAIL (accepted)\n"); failures++;
    } else printf("OK\n");

    /* Correct refresh: refill to 3 fuses, re-keying the payload. */
    printf("  refresh (refill to 3) ... ");
    if (depo_fuse_refresh(cute, MASTER, REFRESH, 3) != 0) { printf("FAIL\n"); failures++; }
    else printf("OK\n");

    /* After refresh the container must still yield the ORIGINAL plaintext,
     * exactly 3 times (proving no corruption + correct refill). */
    int good = 0;
    for (int i = 1; i <= 4; i++) {
        ok = 0;
        int rc = unlock_check(cute, &ok);
        if (rc == 0 && ok) good++;
    }
    printf("  round-trip: %d/3 unlocks returned original plaintext ... ", good);
    if (good == 3) printf("OK\n"); else { printf("FAIL\n"); failures++; }

    /* Now exhausted: refresh must refuse (payload no longer decryptable). */
    printf("  refresh on exhausted container refused ... ");
    if (depo_fuse_refresh(cute, MASTER, REFRESH, 0) == 0) {
        printf("FAIL (accepted)\n"); failures++;
    } else printf("OK\n");

    unlink(cute);
    unlink(pt);

    if (failures) { printf("FAILED (%d)\n", failures); return 1; }
    printf("all fuse-refresh tests passed\n");
    return 0;
}
