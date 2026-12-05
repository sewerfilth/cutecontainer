/*
 * cascade.c — see cascade.h. Thin wrapper over the multi-tree Schnorr
 * scheme in multitree.c; cascade.h's epoch/time bookkeeping is kept,
 * the actual signing mechanism is multitree's.
 */

#include <string.h>
#include <cutecontainer/crypt/cascade.h>

int cc_cascade_plot(
    cc_cascade_key *key,
    const uint8_t seed[CC_CASCADE_SEED_LEN],
    const char *namespace_str,
    uint32_t epoch_len,
    uint64_t now)
{
    if (!key || !seed || !namespace_str || epoch_len == 0)
        return -1;

    if (cc_mt_keygen(&key->mt, seed, namespace_str) != 0)
        return -1;

    key->plotted_at = now;
    key->epoch_len = epoch_len;

    memset(key->namespace, 0, CC_CASCADE_NAMESPACE_LEN);
    size_t ns_len = strlen(namespace_str);
    if (ns_len > CC_CASCADE_NAMESPACE_LEN) ns_len = CC_CASCADE_NAMESPACE_LEN;
    memcpy(key->namespace, namespace_str, ns_len);

    return 0;
}

void cc_cascade_pubkey_from(
    cc_cascade_pubkey *pub,
    const cc_cascade_key *key)
{
    cc_mt_pubkey_from(&pub->mt, &key->mt);
    pub->plotted_at = key->plotted_at;
    pub->epoch_len = key->epoch_len;
    memcpy(pub->namespace, key->namespace, CC_CASCADE_NAMESPACE_LEN);
}

uint32_t cc_cascade_epoch_for(
    const cc_cascade_key *key,
    uint64_t timestamp)
{
    if (timestamp <= key->plotted_at)
        return 0;
    return (uint32_t)((timestamp - key->plotted_at) / key->epoch_len);
}

int cc_cascade_sign(
    cc_cascade_sig *sig,
    const uint8_t *msg, size_t len,
    cc_cascade_key *key,
    uint32_t epoch)
{
    if (!sig || !key)
        return -1;
    return cc_mt_sign(sig, msg, len, &key->mt, epoch);
}

int cc_cascade_verify(
    const cc_cascade_sig *sig,
    const uint8_t *msg, size_t len,
    const cc_cascade_pubkey *pub,
    uint32_t epoch)
{
    if (!sig || !pub)
        return -1;
    if (sig->epoch != epoch)
        return -1;
    return cc_mt_verify(sig, msg, len, &pub->mt);
}
