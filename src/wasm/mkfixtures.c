/*
 * mkfixtures.c — produce test .cute fixtures using the library's own writers.
 *   plain.cute : unified CUTE v5, RAW+COMPRESSED, meta="hello.txt", payload=MSG
 *   enc.cute   : depo v4 password container (password="s3cret"), payload=MSG
 * Usage: mkfixtures <outdir>
 */
#include "cutecontainer/container.h"
#include "cutecontainer/depo.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MSG[] = "hello cute\n";

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : ".";
    char path[1024];

    /* ---- plaintext unified container (compressed) ---- */
    cc_container *c = cc_container_create(CC_TYPE_RAW);
    cc_container_set_meta(c, "hello.txt", 9);
    cc_container_set_payload(c, MSG, strlen(MSG));
    cc_container_set_layers(c, CC_LAYER_COMPRESSED);
    snprintf(path, sizeof(path), "%s/plain.cute", dir);
    if (cc_container_write_file(c, path) != CC_OK) {
        fprintf(stderr, "plain write failed\n"); return 1;
    }
    cc_container_destroy(c);
    printf("wrote %s\n", path);

    /* ---- encrypted depo container (simple password) ---- */
    char inpath[1024];
    snprintf(inpath, sizeof(inpath), "%s/plain.txt", dir);
    FILE *f = fopen(inpath, "wb");
    if (!f) { fprintf(stderr, "tmp write failed\n"); return 1; }
    fwrite(MSG, 1, strlen(MSG), f);
    fclose(f);

    snprintf(path, sizeof(path), "%s/enc.cute", dir);
    depo_opts o = depo_opts_default();
    o.password = "s3cret";
    o.headless = 1;
    if (depo_encrypt_file(inpath, path, &o) != 0) {
        fprintf(stderr, "enc write failed\n"); return 1;
    }
    printf("wrote %s\n", path);
    return 0;
}
