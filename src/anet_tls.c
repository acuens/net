/*
 * anet_tls.c - the bridge to acuens/tls 1.0.0, the only source that includes acuens_tls.h. It
 * drives the Sans-I/O connection through its zero-copy buffers (atls_cipher_in_buf / _commit,
 * atls_cipher_out_buf / _commit). Clients offer X25519MLKEM768 first (with an X25519 key share,
 * then secp256r1 through HelloRetryRequest), ALPN h2 and http/1.1 (or one of them), and check the
 * server against the system's roots plus any CA given. Servers load a PEM chain and an Ed25519 or
 * ECDSA P-256 key and choose h2 or http/1.1. Not compiled with -DANET_NO_TLS.
 */
#include "anet_internal.h"

#include "acuens_tls.h"

struct anet_tls_ctx {
    atls_config cfg[3]; /* by ALPN mode: auto, http/1.1, h2 (a server uses cfg[0]) */
    atls_trust *trust;
    atls_identity *id;
    char name[256];     /* the name to check instead of the URL's host */
};

static const char *const ALPN_AUTO[2] = {"h2", "http/1.1"};
static const char *const ALPN_H1[1] = {"http/1.1"};
static const char *const ALPN_H2[1] = {"h2"};

#define CONN(t) ((atls_conn *)(void *)(t))

static int map(int rc) {
    if (rc >= 0) return rc; /* ATLS_OK, _WANT_READ, _WANT_WRITE, _CLOSED have the same values */
    return rc == ATLS_ERR_NOMEM ? ANET_ERR_NOMEM : rc == ATLS_ERR_LIMIT ? ANET_ERR_LIMIT : ANET_ERR_TLS;
}

void anet_tls_allocator(void *(*a)(void *, size_t), void (*f)(void *, void *), void *ctx) { atls_set_allocator(a, f, ctx); }

int anet_tls_random(void *dst, size_t n) { return atls_random(dst, n) == ATLS_OK ? ANET_OK : ANET_ERR_IO; }

static void set_alpn(anet_tls_ctx *x) {
    x->cfg[0].alpn = ALPN_AUTO, x->cfg[0].n_alpn = 2;
    x->cfg[1].alpn = ALPN_H1, x->cfg[1].n_alpn = 1;
    x->cfg[2].alpn = ALPN_H2, x->cfg[2].n_alpn = 1;
}

int anet_tls_ctx_client(anet_tls_ctx **out, const anet_tls_opts *o, int alpn) {
    anet_tls_ctx *x;
    int rc = ATLS_OK, i;
    size_t added = 0;
    (void)alpn;
    *out = 0;
    if (!(x = (anet_tls_ctx *)anet_zalloc(sizeof *x))) return ANET_ERR_NOMEM;
    if (atls_trust_new(&x->trust) != ATLS_OK) {
        anet_free(x);
        return ANET_ERR_NOMEM;
    }
    if (!(o && (o->no_system_roots || o->insecure))) {
        rc = atls_trust_load_system(x->trust, &added);
        if (rc == ATLS_ERR_NOMEM) goto fail;
        rc = ATLS_OK; /* no system store: only the CA given */
    }
    if (o && o->ca_pem && o->ca_len) {
        size_t k = 0;
        if (o->ca_len > 11 && strstr(o->ca_pem, "-----BEGIN ")) rc = atls_trust_add_pem(x->trust, o->ca_pem, o->ca_len, &k);
        else rc = atls_trust_add_der(x->trust, (const uint8_t *)o->ca_pem, o->ca_len), k = rc == ATLS_OK;
        if (rc != ATLS_OK || !k) {
            rc = rc == ATLS_ERR_NOMEM ? rc : ATLS_ERR_DECODE;
            goto fail;
        }
    }
    if (!(o && o->insecure) && !atls_trust_count(x->trust)) {
        rc = ATLS_ERR_CERT_UNTRUSTED;
        goto fail;
    }
    for (i = 0; i < 3; i++) {
        atls_config_init(&x->cfg[i]);
        x->cfg[i].trust = x->trust;
        x->cfg[i].verify = o && o->insecure ? ATLS_VERIFY_NONE : ATLS_VERIFY_PEER;
        x->cfg[i].now = o ? o->now : 0;
    }
    set_alpn(x);
    if (o && o->server_name && anet_copy(x->name, sizeof x->name, o->server_name, strlen(o->server_name))) {
        rc = ATLS_ERR_ARG;
        goto fail;
    }
    *out = x;
    return ANET_OK;
fail:
    atls_trust_free(x->trust);
    anet_free(x);
    return map(rc);
}

int anet_tls_ctx_server(anet_tls_ctx **out, const char *cert, size_t clen, const char *key, size_t klen, int h2) {
    anet_tls_ctx *x;
    int rc;
    *out = 0;
    if (!cert || !key) return ANET_ERR_ARG;
    if (!(x = (anet_tls_ctx *)anet_zalloc(sizeof *x))) return ANET_ERR_NOMEM;
    if ((rc = atls_identity_new_pem(&x->id, cert, clen, key, klen)) != ATLS_OK) {
        anet_free(x);
        return rc == ATLS_ERR_NOMEM ? ANET_ERR_NOMEM : ANET_ERR_TLS;
    }
    atls_config_init(&x->cfg[0]);
    x->cfg[0].identity = x->id;
    if (h2) x->cfg[0].alpn = ALPN_AUTO, x->cfg[0].n_alpn = 2;
    else x->cfg[0].alpn = ALPN_H1, x->cfg[0].n_alpn = 1;
    *out = x;
    return ANET_OK;
}

void anet_tls_ctx_free(anet_tls_ctx *x) {
    if (!x) return;
    atls_trust_free(x->trust);
    atls_identity_free(x->id);
    anet_free(x);
}

int anet_tls_new(anet_tls **out, anet_tls_ctx *x, const char *host, int alpn) {
    atls_conn *c = 0;
    int rc;
    *out = 0;
    if (!x) return ANET_ERR_ARG;
    if (x->id) {
        rc = atls_conn_new_server(&c, &x->cfg[0]);
    } else {
        const atls_config *cfg = &x->cfg[alpn == ANET_ALPN_H1 ? 1 : alpn == ANET_ALPN_H2 ? 2 : 0];
        const char *name = x->name[0] ? x->name : host;
        if (cfg->verify == ATLS_VERIFY_NONE && name && !name[0]) name = 0;
        rc = atls_conn_new_client(&c, cfg, name);
    }
    if (rc != ATLS_OK) return map(rc);
    *out = (anet_tls *)(void *)c;
    return ANET_OK;
}

void anet_tls_free(anet_tls *t) { atls_conn_free(CONN(t)); }
int anet_tls_in_buf(anet_tls *t, uint8_t **p, size_t *cap) { return map(atls_cipher_in_buf(CONN(t), p, cap)); }
int anet_tls_in_commit(anet_tls *t, size_t n) { return map(atls_cipher_in_commit(CONN(t), n)); }
int anet_tls_out_buf(anet_tls *t, const uint8_t **p, size_t *n) { return map(atls_cipher_out_buf(CONN(t), p, n)); }
int anet_tls_out_commit(anet_tls *t, size_t n) { return map(atls_cipher_out_commit(CONN(t), n)); }
int anet_tls_step(anet_tls *t) { return map(atls_handshake_step(CONN(t))); }
int anet_tls_read(anet_tls *t, void *buf, size_t cap, size_t *n) { return map(atls_read_plain(CONN(t), buf, cap, n)); }
int anet_tls_write(anet_tls *t, const void *d, size_t n, size_t *taken) { return map(atls_write_plain(CONN(t), d, n, taken)); }
int anet_tls_close(anet_tls *t) { return map(atls_close_notify(CONN(t))); }
size_t anet_tls_pending(const anet_tls *t) { return atls_pending_cipher((const atls_conn *)(const void *)t); }
const char *anet_tls_why(const anet_tls *t) { return atls_conn_error((const atls_conn *)(const void *)t); }

void anet_tls_info(const anet_tls *t, char *alpn, size_t cap, uint16_t *group, uint16_t *cipher) {
    atls_info i;
    if (atls_negotiated_info((const atls_conn *)(const void *)t, &i) != ATLS_OK) return;
    if (alpn) anet_copy(alpn, cap, i.alpn, strlen(i.alpn));
    if (group) *group = i.group;
    if (cipher) *cipher = i.cipher;
}

/* PEM text of der under label, from anet_alloc */
static char *pem(const char *label, const uint8_t *der, size_t n, size_t *len) {
    size_t b64 = 4 * ((n + 2) / 3), lines = b64 / 64 + 1, cap = b64 + lines + 2 * strlen(label) + 40, o = 0, i;
    char *out = (char *)anet_alloc(cap), *tmp = (char *)anet_alloc(b64 + 1);
    if (!out || !tmp) {
        anet_free(out), anet_free(tmp);
        return 0;
    }
    anet_b64_encode(tmp, der, n);
    memcpy(out + o, "-----BEGIN ", 11), o += 11;
    memcpy(out + o, label, strlen(label)), o += strlen(label);
    memcpy(out + o, "-----\n", 6), o += 6;
    for (i = 0; i < b64; i += 64) {
        size_t k = b64 - i < 64 ? b64 - i : 64;
        memcpy(out + o, tmp + i, k), o += k;
        out[o++] = '\n';
    }
    memcpy(out + o, "-----END ", 9), o += 9;
    memcpy(out + o, label, strlen(label)), o += strlen(label);
    memcpy(out + o, "-----\n", 6), o += 6;
    out[o] = 0;
    anet_free(tmp);
    *len = o;
    return out;
}

int anet_tls_ephemeral(char **cert, size_t *clen, char **key, size_t *klen) {
    static const uint8_t name[22] = {0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09,
                                     'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'};
    static const uint8_t alg[7] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};
    static const uint8_t san[32] = {0xa3, 0x1e, 0x30, 0x1c, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x13, 0x30, 0x11, 0x82,
                                    0x09, 'l',  'o',  'c',  'a',  'l',  'h',  'o',  's',  't',  0x87, 0x04, 0x7f, 0x00, 0x00, 0x01};
    uint8_t seed[32], pub[32], tbs[170], c[247], k[48], sig[64];
    size_t n = 0;
    *cert = *key = 0;
    if (atls_ed25519_keygen(pub, seed) != ATLS_OK) return ANET_ERR_IO;
    memcpy(tbs, "\x30\x81\xa7\xa0\x03\x02\x01\x02\x02\x01\x01", 11), n = 11; /* v3, serial 1 */
    memcpy(tbs + n, alg, 7), n += 7;
    memcpy(tbs + n, name, 22), n += 22;
    memcpy(tbs + n, "\x30\x1e\x17\x0d" "200101000000Z" "\x17\x0d" "491231235959Z", 32), n += 32;
    memcpy(tbs + n, name, 22), n += 22;
    memcpy(tbs + n, "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", 12), n += 12;
    memcpy(tbs + n, pub, 32), n += 32;
    memcpy(tbs + n, san, 32), n += 32; /* subjectAltName: dNSName localhost, iPAddress 127.0.0.1 */
    atls_ed25519_sign(sig, tbs, n, seed, pub);
    memcpy(c, "\x30\x81\xf4", 3);
    memcpy(c + 3, tbs, 170);
    memcpy(c + 173, alg, 7);
    memcpy(c + 180, "\x03\x41\x00", 3);
    memcpy(c + 183, sig, 64);
    memcpy(k, "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20", 16); /* PKCS #8 */
    memcpy(k + 16, seed, 32);
    *cert = pem("CERTIFICATE", c, sizeof c, clen);
    *key = pem("PRIV" "ATE KEY", k, sizeof k, klen);
    atls_wipe(seed, sizeof seed), atls_wipe(k, sizeof k);
    if (!*cert || !*key) {
        if (*key) atls_wipe(*key, *klen);
        anet_free(*cert), anet_free(*key);
        *cert = *key = 0;
        return ANET_ERR_NOMEM;
    }
    return ANET_OK;
}

/* both ends of a TLS 1.3 connection in memory: the ephemeral certificate checked, h2 agreed, a record each way */
int anet_tls_selftest(char *why, size_t cap) {
    char *cert = 0, *key = 0, buf[8];
    size_t cl = 0, kl = 0, n;
    anet_tls_ctx *cx = 0, *sx = 0;
    anet_tls *c = 0, *s = 0;
    anet_tls_opts o;
    uint16_t group = 0, cipher = 0;
    char alpn[16] = "";
    int rc, i, cd = 0, sd = 0;
    memset(&o, 0, sizeof o);
    if ((rc = anet_tls_ephemeral(&cert, &cl, &key, &kl)) != 0) goto out;
    o.ca_pem = cert, o.ca_len = cl, o.no_system_roots = 1;
    if ((rc = anet_tls_ctx_client(&cx, &o, 0)) != 0 || (rc = anet_tls_ctx_server(&sx, cert, cl, key, kl, 1)) != 0) goto out;
    if ((rc = anet_tls_new(&c, cx, "localhost", ANET_ALPN_AUTO)) != 0 || (rc = anet_tls_new(&s, sx, 0, 0)) != 0) goto out;
    for (i = 0; i < 16 && !(cd && sd); i++) { /* each side's records to the other */
        int k;
        for (k = 0; k < 2; k++) {
            anet_tls *from = k ? s : c, *to = k ? c : s;
            const uint8_t *p;
            uint8_t *q;
            size_t m, room;
            int st = anet_tls_step(from);
            if (st < 0) {
                rc = st;
                goto out;
            }
            if (!st) {
                if (k) sd = 1;
                else cd = 1;
            }
            anet_tls_out_buf(from, &p, &m);
            anet_tls_in_buf(to, &q, &room);
            if (m > room) m = room;
            memcpy(q, p, m);
            anet_tls_in_commit(to, m), anet_tls_out_commit(from, m);
        }
    }
    rc = cd && sd ? ANET_OK : ANET_ERR_TLS;
    if (!rc && (rc = anet_tls_write(c, "ping", 4, &n)) == 0) {
        const uint8_t *p;
        uint8_t *q;
        size_t m, room;
        anet_tls_out_buf(c, &p, &m);
        anet_tls_in_buf(s, &q, &room);
        memcpy(q, p, m < room ? m : room);
        anet_tls_in_commit(s, m < room ? m : room), anet_tls_out_commit(c, m);
        rc = anet_tls_read(s, buf, sizeof buf, &n);
        if (!rc && (n != 4 || memcmp(buf, "ping", 4))) rc = ANET_ERR_TLS;
    }
    if (!rc) anet_tls_info(c, alpn, sizeof alpn, &group, &cipher);
    if (!rc && (strcmp(alpn, "h2") || group != ATLS_GROUP_X25519MLKEM768)) rc = ANET_ERR_TLS;
out:
    if (why && cap) anet_copy(why, cap, rc ? "handshake in memory failed" : "a TLS 1.3 handshake in memory: X25519MLKEM768, Ed25519, h2",
                              rc ? 26 : 59);
    anet_tls_free(c), anet_tls_free(s);
    anet_tls_ctx_free(cx), anet_tls_ctx_free(sx);
    if (key) atls_wipe(key, kl);
    anet_free(cert), anet_free(key);
    return rc ? ANET_ERR_TLS : ANET_OK;
}
