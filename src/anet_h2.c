/*
 * anet_h2.c - HTTP/2 without I/O: HPACK (RFC 7541) and the connection (RFC 9113).
 *
 * HPACK: the 61-entry static table, a dynamic table with FIFO eviction bounded by the size the
 * peer may use, integers with an overflow guard (28 bits), Huffman strings encoded from the
 * appendix B table and decoded strictly (padding of at most 7 bits, all ones; EOS inside refused).
 *
 * The connection: the preface, SETTINGS (and ACK), HEADERS, CONTINUATION, DATA, WINDOW_UPDATE,
 * PING (and ACK), RST_STREAM, GOAWAY; PRIORITY checked and ignored; no server push. Many streams at
 * once, flow control on both sides (WINDOW_UPDATE sent as data is consumed). Guards: pseudo-header
 * order and presence, lower-case names, no connection-specific fields, WINDOW_UPDATE of 0, windows
 * past 2^31-1, frames over SETTINGS_MAX_FRAME_SIZE, at most 32 CONTINUATION frames and 64 KiB per
 * header block (CVE-2024-27316), at most 200 RST_STREAM per 10 s (CVE-2023-44487), at most 1 MiB of
 * unsent control frames (PING / SETTINGS floods).
 */
#include "anet_internal.h"

/* RFC 7541 appendix B: the code of each symbol (EOS is 256) and its length in bits */
static const uint32_t HC[257] = {
    0x1ff8u, 0x7fffd8u, 0xfffffe2u, 0xfffffe3u, 0xfffffe4u, 0xfffffe5u, 0xfffffe6u, 0xfffffe7u, 0xfffffe8u, 0xffffeau,
    0x3ffffffcu, 0xfffffe9u, 0xfffffeau, 0x3ffffffdu, 0xfffffebu, 0xfffffecu, 0xfffffedu, 0xfffffeeu, 0xfffffefu, 0xffffff0u,
    0xffffff1u, 0xffffff2u, 0x3ffffffeu, 0xffffff3u, 0xffffff4u, 0xffffff5u, 0xffffff6u, 0xffffff7u, 0xffffff8u, 0xffffff9u,
    0xffffffau, 0xffffffbu, 0x14u, 0x3f8u, 0x3f9u, 0xffau, 0x1ff9u, 0x15u, 0xf8u, 0x7fau,
    0x3fau, 0x3fbu, 0xf9u, 0x7fbu, 0xfau, 0x16u, 0x17u, 0x18u, 0x0u, 0x1u,
    0x2u, 0x19u, 0x1au, 0x1bu, 0x1cu, 0x1du, 0x1eu, 0x1fu, 0x5cu, 0xfbu,
    0x7ffcu, 0x20u, 0xffbu, 0x3fcu, 0x1ffau, 0x21u, 0x5du, 0x5eu, 0x5fu, 0x60u,
    0x61u, 0x62u, 0x63u, 0x64u, 0x65u, 0x66u, 0x67u, 0x68u, 0x69u, 0x6au,
    0x6bu, 0x6cu, 0x6du, 0x6eu, 0x6fu, 0x70u, 0x71u, 0x72u, 0xfcu, 0x73u,
    0xfdu, 0x1ffbu, 0x7fff0u, 0x1ffcu, 0x3ffcu, 0x22u, 0x7ffdu, 0x3u, 0x23u, 0x4u,
    0x24u, 0x5u, 0x25u, 0x26u, 0x27u, 0x6u, 0x74u, 0x75u, 0x28u, 0x29u,
    0x2au, 0x7u, 0x2bu, 0x76u, 0x2cu, 0x8u, 0x9u, 0x2du, 0x77u, 0x78u,
    0x79u, 0x7au, 0x7bu, 0x7ffeu, 0x7fcu, 0x3ffdu, 0x1ffdu, 0xffffffcu, 0xfffe6u, 0x3fffd2u,
    0xfffe7u, 0xfffe8u, 0x3fffd3u, 0x3fffd4u, 0x3fffd5u, 0x7fffd9u, 0x3fffd6u, 0x7fffdau, 0x7fffdbu, 0x7fffdcu,
    0x7fffddu, 0x7fffdeu, 0xffffebu, 0x7fffdfu, 0xffffecu, 0xffffedu, 0x3fffd7u, 0x7fffe0u, 0xffffeeu, 0x7fffe1u,
    0x7fffe2u, 0x7fffe3u, 0x7fffe4u, 0x1fffdcu, 0x3fffd8u, 0x7fffe5u, 0x3fffd9u, 0x7fffe6u, 0x7fffe7u, 0xffffefu,
    0x3fffdau, 0x1fffddu, 0xfffe9u, 0x3fffdbu, 0x3fffdcu, 0x7fffe8u, 0x7fffe9u, 0x1fffdeu, 0x7fffeau, 0x3fffddu,
    0x3fffdeu, 0xfffff0u, 0x1fffdfu, 0x3fffdfu, 0x7fffebu, 0x7fffecu, 0x1fffe0u, 0x1fffe1u, 0x3fffe0u, 0x1fffe2u,
    0x7fffedu, 0x3fffe1u, 0x7fffeeu, 0x7fffefu, 0xfffeau, 0x3fffe2u, 0x3fffe3u, 0x3fffe4u, 0x7ffff0u, 0x3fffe5u,
    0x3fffe6u, 0x7ffff1u, 0x3ffffe0u, 0x3ffffe1u, 0xfffebu, 0x7fff1u, 0x3fffe7u, 0x7ffff2u, 0x3fffe8u, 0x1ffffecu,
    0x3ffffe2u, 0x3ffffe3u, 0x3ffffe4u, 0x7ffffdeu, 0x7ffffdfu, 0x3ffffe5u, 0xfffff1u, 0x1ffffedu, 0x7fff2u, 0x1fffe3u,
    0x3ffffe6u, 0x7ffffe0u, 0x7ffffe1u, 0x3ffffe7u, 0x7ffffe2u, 0xfffff2u, 0x1fffe4u, 0x1fffe5u, 0x3ffffe8u, 0x3ffffe9u,
    0xffffffdu, 0x7ffffe3u, 0x7ffffe4u, 0x7ffffe5u, 0xfffecu, 0xfffff3u, 0xfffedu, 0x1fffe6u, 0x3fffe9u, 0x1fffe7u,
    0x1fffe8u, 0x7ffff3u, 0x3fffeau, 0x3fffebu, 0x1ffffeeu, 0x1ffffefu, 0xfffff4u, 0xfffff5u, 0x3ffffeau, 0x7ffff4u,
    0x3ffffebu, 0x7ffffe6u, 0x3ffffecu, 0x3ffffedu, 0x7ffffe7u, 0x7ffffe8u, 0x7ffffe9u, 0x7ffffeau, 0x7ffffebu, 0xffffffeu,
    0x7ffffecu, 0x7ffffedu, 0x7ffffeeu, 0x7ffffefu, 0x7fffff0u, 0x3ffffeeu, 0x3fffffffu};
static const uint8_t HL[257] = {
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30};
/* the canonical decoder: symbols in code order and how many codes have each length */
static const uint16_t HS[257] = {
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57, 61, 65,
    95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76,
    77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119, 120, 121, 122, 38, 42, 44, 59,
    88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91, 93, 126, 94, 125, 60, 96, 123, 92,
    195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129,
    132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232,
    233, 1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182,
    183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193,
    200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245,
    246, 247, 248, 250, 251, 252, 253, 254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20,
    21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249, 10, 13, 22, 256};
static const uint16_t HN[31] = {0, 0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3, 0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29, 0, 4};

/* ------------------------------------------------------------------ Huffman */

int anet_huffman_encode(const void *in, size_t n, uint8_t *out, size_t cap, size_t *len) {
    const uint8_t *s = (const uint8_t *)in;
    uint64_t acc = 0;
    int bits = 0;
    size_t i, o = 0;
    if (len) *len = 0;
    if ((!in && n) || (!out && cap)) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        acc = acc << HL[s[i]] | HC[s[i]];
        bits += HL[s[i]];
        while (bits >= 8) {
            if (o >= cap) return ANET_ERR_LIMIT;
            bits -= 8;
            out[o++] = (uint8_t)(acc >> bits);
        }
        acc &= ((uint64_t)1 << bits) - 1u;
    }
    if (bits) {
        if (o >= cap) return ANET_ERR_LIMIT;
        out[o++] = (uint8_t)(acc << (8 - bits) | ((1u << (8 - bits)) - 1u)); /* the EOS prefix: all ones */
    }
    if (len) *len = o;
    return ANET_OK;
}

static size_t huff_len(const uint8_t *s, size_t n) {
    size_t bits = 0, i;
    for (i = 0; i < n; i++) bits += HL[s[i]];
    return (bits + 7) / 8;
}

int anet_huffman_decode(const uint8_t *in, size_t n, char *out, size_t cap, size_t *len) {
    int code = 0, first = 0, index = 0, l = 0, ones = 1;
    size_t i, o = 0;
    if (len) *len = 0;
    if ((!in && n) || !out) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        int b;
        for (b = 7; b >= 0; b--) {
            int bit = (in[i] >> b) & 1, count;
            code |= bit;
            ones &= bit;
            l++;
            count = HN[l];
            if (code - count < first) {
                int sym = HS[index + (code - first)];
                if (sym == 256) return ANET_ERR_H2; /* EOS inside the string */
                if (o + 1 >= cap) return ANET_ERR_LIMIT;
                out[o++] = (char)sym;
                code = first = index = l = 0, ones = 1;
                continue;
            }
            if (l >= 30) return ANET_ERR_H2;
            index += count, first += count;
            first <<= 1, code <<= 1;
        }
    }
    if (l > 7 || !ones) return ANET_ERR_H2; /* padding: at most 7 bits, all ones */
    out[o] = 0;
    if (len) *len = o;
    return ANET_OK;
}

/* ------------------------------------------------------------------ HPACK */

static const char SNAMES[] = ":authority\0:method\0:method\0:path\0:path\0:scheme\0:scheme\0:status\0:status\0:status\0:status\0"
                            ":status\0:status\0:status\0accept-charset\0accept-encoding\0accept-language\0accept-ranges\0accept\0"
                            "access-control-allow-origin\0age\0allow\0authorization\0cache-control\0content-disposition\0"
                            "content-encoding\0content-language\0content-length\0content-location\0content-range\0content-type\0"
                            "cookie\0date\0etag\0expect\0expires\0from\0host\0if-match\0if-modified-since\0if-none-match\0"
                            "if-range\0if-unmodified-since\0last-modified\0link\0location\0max-forwards\0proxy-authenticate\0"
                            "proxy-authorization\0range\0referer\0refresh\0retry-after\0server\0set-cookie\0"
                            "strict-transport-security\0transfer-encoding\0user-agent\0vary\0via\0www-authenticate\0";
static const char *const SV[14] = {"", "GET", "POST", "/", "/index.html", "http", "https", "200", "204", "206", "304", "400", "404", "500"};
#define SVAL(i) ((i) < 14 ? SV[i] : (i) == 15 ? "gzip, deflate" : "")

static const char *sname(int i) { /* the static table's name i (0-based) */
    const char *p = SNAMES;
    while (i--) p += strlen(p) + 1;
    return p;
}

typedef struct hent {
    char *name, *value;
    size_t nl, vl;
} hent;

struct anet_hpack {
    hent *e;
    size_t n, cap;
    size_t size, max, limit;
    int update;          /* encoder: a size update is due */
    size_t update_min;   /* the smallest size since the last block */
};

int anet_hpack_new(anet_hpack **out, size_t table_size) {
    anet_hpack *h;
    if (!out) return ANET_ERR_ARG;
    if (!(h = (anet_hpack *)anet_zalloc(sizeof *h))) return ANET_ERR_NOMEM;
    h->max = h->limit = table_size;
    *out = h;
    return ANET_OK;
}

static void evict_to(anet_hpack *h, size_t room) {
    while (h->n && h->size + room > h->max) {
        hent *e = &h->e[--h->n];
        h->size -= e->nl + e->vl + 32;
        anet_free(e->name);
    }
}

void anet_hpack_free(anet_hpack *h) {
    if (!h) return;
    h->max = 0;
    evict_to(h, 0);
    anet_free(h->e);
    anet_free(h);
}

size_t anet_hpack_table_size(const anet_hpack *h) { return h ? h->size : 0; }

int anet_hpack_set_max(anet_hpack *h, size_t n) {
    if (!h) return ANET_ERR_ARG;
    h->limit = n;
    if (n > 4096) n = 4096; /* an encoder never uses more than 4 KiB */
    if (n != h->max || h->update) {
        if (!h->update || n < h->update_min) h->update_min = n;
        h->update = 1;
        h->max = n;
        evict_to(h, 0);
    }
    return ANET_OK;
}

static int insert(anet_hpack *h, const char *name, size_t nl, const char *value, size_t vl) {
    size_t need = nl + vl + 32;
    char *p;
    evict_to(h, need);
    if (need > h->max) return ANET_OK; /* larger than the table: the table is now empty */
    if (h->n == h->cap) {
        size_t cap = h->cap ? h->cap * 2 : 16;
        hent *e = (hent *)anet_alloc(cap * sizeof *e);
        if (!e) return ANET_ERR_NOMEM;
        if (h->n) memcpy(e, h->e, h->n * sizeof *e);
        anet_free(h->e);
        h->e = e, h->cap = cap;
    }
    if (!(p = (char *)anet_alloc(nl + vl + 2))) return ANET_ERR_NOMEM;
    memcpy(p, name, nl), p[nl] = 0;
    memcpy(p + nl + 1, value, vl), p[nl + 1 + vl] = 0;
    memmove(h->e + 1, h->e, h->n * sizeof *h->e);
    h->e[0].name = p, h->e[0].nl = nl, h->e[0].value = p + nl + 1, h->e[0].vl = vl;
    h->n++;
    h->size += need;
    return ANET_OK;
}

static int put_int(uint8_t *out, size_t cap, size_t *o, unsigned flags, int prefix, uint64_t v) {
    uint64_t max = (1u << prefix) - 1u;
    if (*o >= cap) return ANET_ERR_LIMIT;
    if (v < max) {
        out[(*o)++] = (uint8_t)(flags | v);
        return ANET_OK;
    }
    out[(*o)++] = (uint8_t)(flags | max);
    v -= max;
    while (v >= 128) {
        if (*o >= cap) return ANET_ERR_LIMIT;
        out[(*o)++] = (uint8_t)(v & 127u) | 128u;
        v >>= 7;
    }
    if (*o >= cap) return ANET_ERR_LIMIT;
    out[(*o)++] = (uint8_t)v;
    return ANET_OK;
}

static int get_int(const uint8_t *in, size_t n, size_t *pos, int prefix, uint32_t *v) {
    uint32_t max = (1u << prefix) - 1u, x;
    int m = 0;
    if (*pos >= n) return ANET_ERR_H2;
    x = in[(*pos)++] & max;
    if (x == max) {
        for (;;) {
            uint8_t b;
            if (*pos >= n || m > 21) return ANET_ERR_H2; /* an integer of more than 28 bits */
            b = in[(*pos)++];
            x += (uint32_t)(b & 127u) << m;
            m += 7;
            if (!(b & 128)) break;
        }
    }
    *v = x;
    return ANET_OK;
}

static int put_str(uint8_t *out, size_t cap, size_t *o, const char *s, size_t n, int huffman) {
    size_t hl = huffman ? huff_len((const uint8_t *)s, n) : n + 1, k;
    int rc;
    if (huffman && hl <= n) { /* ties go to Huffman, as in RFC 7541 C.6 */
        if ((rc = put_int(out, cap, o, 0x80, 7, hl)) != 0) return rc;
        if ((rc = anet_huffman_encode(s, n, out + *o, cap - *o, &k)) != 0) return rc;
        *o += k;
        return ANET_OK;
    }
    if ((rc = put_int(out, cap, o, 0, 7, n)) != 0) return rc;
    if (cap - *o < n) return ANET_ERR_LIMIT;
    memcpy(out + *o, s, n);
    *o += n;
    return ANET_OK;
}

static int sensitive(const char *name) {
    return !strcmp(name, "authorization") || !strcmp(name, "proxy-authorization") || !strcmp(name, "cookie");
}

int anet_hpack_encode(anet_hpack *h, const anet_header *hs, size_t n, int huffman, uint8_t *out, size_t cap, size_t *len) {
    size_t o = 0, i, k;
    int rc;
    if (len) *len = 0;
    if (!h || (!hs && n) || !out || !len) return ANET_ERR_ARG;
    if (h->update) { /* the smallest size since the last block first, then the current one */
        if ((rc = put_int(out, cap, &o, 0x20, 5, h->update_min)) != 0) return rc;
        if (h->update_min != h->max && (rc = put_int(out, cap, &o, 0x20, 5, h->max)) != 0) return rc;
        h->update = 0;
    }
    for (i = 0; i < n; i++) {
        const char *nm = hs[i].name, *vl = hs[i].value;
        size_t nl = strlen(nm), vlen = strlen(vl), name_idx = 0, exact = 0;
        const char *sn = SNAMES;
        for (k = 0; k < 61 && !exact; k++, sn += strlen(sn) + 1) {
            if (strcmp(sn, nm)) continue;
            if (!name_idx) name_idx = k + 1;
            if (!strcmp(SVAL(k), vl) && (k < 14 || k == 15)) exact = k + 1;
        }
        for (k = 0; k < h->n && !exact; k++) {
            if (h->e[k].nl != nl || memcmp(h->e[k].name, nm, nl)) continue;
            if (!name_idx) name_idx = 62 + k;
            if (h->e[k].vl == vlen && !memcmp(h->e[k].value, vl, vlen)) exact = 62 + k;
        }
        if (exact) {
            if ((rc = put_int(out, cap, &o, 0x80, 7, exact)) != 0) return rc;
            continue;
        }
        if (sensitive(nm)) { /* never indexed (RFC 7541 7.1.3) */
            if ((rc = put_int(out, cap, &o, 0x10, 4, name_idx)) != 0) return rc;
        } else {
            if ((rc = put_int(out, cap, &o, 0x40, 6, name_idx)) != 0) return rc;
        }
        if (!name_idx && (rc = put_str(out, cap, &o, nm, nl, huffman)) != 0) return rc;
        if ((rc = put_str(out, cap, &o, vl, vlen, huffman)) != 0) return rc;
        if (!sensitive(nm) && (rc = insert(h, nm, nl, vl, vlen)) != 0) return rc;
    }
    *len = o;
    return ANET_OK;
}

static int get_str(const uint8_t *in, size_t n, size_t *pos, char *store, size_t cap, size_t *so, size_t *sl, int *bad) {
    uint32_t l;
    int huff, rc;
    size_t k;
    if (*pos >= n) return ANET_ERR_H2;
    huff = in[*pos] & 0x80;
    if ((rc = get_int(in, n, pos, 7, &l)) != 0) return rc;
    if (l > n - *pos) return ANET_ERR_H2;
    if (huff) {
        if ((rc = anet_huffman_decode(in + *pos, l, store + *so, cap - *so, &k)) != 0) return rc;
    } else {
        if (l + 1 > cap - *so) return ANET_ERR_LIMIT;
        memcpy(store + *so, in + *pos, l);
        store[*so + l] = 0;
        k = l;
    }
    for (rc = 0; (size_t)rc < k; rc++) {
        char c = store[*so + (size_t)rc];
        if (!c || c == '\r' || c == '\n') *bad = 1; /* RFC 9113 8.2.1: malformed, the table still kept in step */
    }
    *pos += l;
    *sl = k;
    *so += k + 1;
    return ANET_OK;
}

static int lookup(const anet_hpack *h, uint32_t idx, const char **name, const char **value, size_t *nl, size_t *vl) {
    if (!idx) return ANET_ERR_H2;
    if (idx <= 61) {
        *name = sname((int)idx - 1), *value = SVAL(idx - 1);
        *nl = strlen(*name), *vl = strlen(*value);
        return ANET_OK;
    }
    if (idx - 62 >= h->n) return ANET_ERR_H2;
    *name = h->e[idx - 62].name, *value = h->e[idx - 62].value;
    *nl = h->e[idx - 62].nl, *vl = h->e[idx - 62].vl;
    return ANET_OK;
}

static int copy_in(char *store, size_t cap, size_t *so, const char *s, size_t n) {
    if (n + 1 > cap - *so) return ANET_ERR_LIMIT;
    memcpy(store + *so, s, n);
    store[*so + n] = 0;
    *so += n + 1;
    return ANET_OK;
}

/* the whole block; *bad set for fields RFC 9113 calls malformed (the table stays in step) */
static int decode_block(anet_hpack *h, const uint8_t *in, size_t n, anet_header *hs, size_t max, size_t *count, char *store, size_t cap,
                        int *bad) {
    size_t pos = 0, so = 0;
    int may_update = 1, rc;
    *count = 0, *bad = 0;
    while (pos < n) {
        uint8_t b = in[pos];
        uint32_t idx;
        const char *nm, *vl;
        size_t nl, vlen, at;
        if ((b & 0xe0) == 0x20) { /* a dynamic table size update: only at the start of a block */
            if (!may_update || (rc = get_int(in, n, &pos, 5, &idx)) != 0 || idx > h->limit) return ANET_ERR_H2;
            h->max = idx;
            evict_to(h, 0);
            continue;
        }
        may_update = 0;
        if (*count >= max) return ANET_ERR_LIMIT;
        if (b & 0x80) {
            if ((rc = get_int(in, n, &pos, 7, &idx)) != 0 || (rc = lookup(h, idx, &nm, &vl, &nl, &vlen)) != 0) return ANET_ERR_H2;
            at = so;
            if ((rc = copy_in(store, cap, &so, nm, nl)) != 0 || (rc = copy_in(store, cap, &so, vl, vlen)) != 0) return rc;
            hs[*count].name = store + at, hs[*count].value = store + at + nl + 1;
            (*count)++;
            continue;
        }
        {
            int index = (b & 0x40) != 0, prefix = index ? 6 : 4;
            size_t name_at = so, val_at;
            if ((rc = get_int(in, n, &pos, prefix, &idx)) != 0) return rc;
            if (idx) {
                if ((rc = lookup(h, idx, &nm, &vl, &nl, &vlen)) != 0) return rc;
                if ((rc = copy_in(store, cap, &so, nm, nl)) != 0) return rc;
            } else if ((rc = get_str(in, n, &pos, store, cap, &so, &nl, bad)) != 0) {
                return rc;
            }
            val_at = so;
            if ((rc = get_str(in, n, &pos, store, cap, &so, &vlen, bad)) != 0) return rc;
            if (index && (rc = insert(h, store + name_at, nl, store + val_at, vlen)) != 0) return rc;
            hs[*count].name = store + name_at, hs[*count].value = store + val_at;
            (*count)++;
        }
    }
    return ANET_OK;
}

int anet_hpack_decode(anet_hpack *h, const uint8_t *in, size_t n, anet_header *hs, size_t max, size_t *count, char *store, size_t cap) {
    int bad, rc;
    size_t c;
    if (count) *count = 0;
    if (!h || (!in && n) || (!hs && max) || !count || !store || !cap) return ANET_ERR_ARG;
    rc = decode_block(h, in, n, hs, max, &c, store, cap, &bad);
    if (rc) return rc == ANET_ERR_NOMEM || rc == ANET_ERR_LIMIT ? rc : ANET_ERR_H2;
    *count = c;
    return bad ? ANET_ERR_H2 : ANET_OK;
}

/* ------------------------------------------------------------------ frames */

enum { F_DATA, F_HEADERS, F_PRIORITY, F_RST, F_SETTINGS, F_PUSH, F_PING, F_GOAWAY, F_WINDOW, F_CONT };
enum { E_NO = 0, E_PROTOCOL = 1, E_INTERNAL = 2, E_FLOW = 3, E_SETTINGS_TIMEOUT = 4, E_CLOSED = 5, E_FRAME_SIZE = 6, E_REFUSED = 7,
       E_CANCEL = 8, E_COMPRESSION = 9, E_CALM = 11 };
#define FL_END_STREAM 1
#define FL_ACK 1
#define FL_END_HEADERS 4
#define FL_PADDED 8
#define FL_PRIORITY 32
#define WIN_MAX 0x7fffffffLL
#define MAX_HEADERS 128
#define BLOCK_MAX 65536
#define CONT_MAX 32
#define RST_MAX 200
#define CTRL_MAX (1u << 20)

static const char PREFACE[24] = {'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n'};

typedef struct h2s {
    uint32_t id;
    int local_done, remote_done; /* END_STREAM sent / received */
    int head_sent, head_got;     /* the response head (client: final headers received) */
    int64_t swin, rwin;
    uint32_t consumed;
    anet_buf q;
    int q_end;
    anet_buf trailers; /* "name\0value\0" pairs to send after q */
    size_t n_trailers;
    struct h2s *next;
    int head_req;      /* client: a HEAD request, its response has no body */
    uint64_t want, rx; /* content-length + 1 (0: none or no body) and the DATA bytes received */
} h2s;

struct anet_h2 {
    int server, err, preface, settings_seen, goaway_sent, goaway_recv, hb_active, hb_end, hb_frames;
    anet_h2_cb cb;
    void *ctx;
    anet_h2_settings local, peer;
    anet_hpack *enc, *dec;
    anet_buf in, out, hb;
    size_t out_data; /* of out: DATA frames, which no flood is made of */
    int64_t conn_swin, conn_rwin;
    uint32_t conn_consumed, next_id, last_peer, hb_stream, goaway_code, goaway_last;
    h2s *streams;
    size_t active;
    uint64_t rst_t0;
    int rst_n;
    anet_header *hs;
    char *store;
    char why[96];
};

static void settings_default(anet_h2_settings *s, const anet_h2_settings *from) {
    s->header_table_size = from && from->header_table_size ? from->header_table_size : 4096;
    s->max_concurrent_streams = from && from->max_concurrent_streams ? from->max_concurrent_streams : 100;
    s->initial_window_size = from && from->initial_window_size ? from->initial_window_size : 65535;
    s->max_frame_size = from && from->max_frame_size ? from->max_frame_size : 16384;
    s->max_header_list_size = from && from->max_header_list_size ? from->max_header_list_size : 65536;
}

static int frame(anet_h2 *h, int type, int flags, uint32_t id, const void *p, size_t n) {
    uint8_t hd[9];
    int rc;
    hd[0] = (uint8_t)(n >> 16), hd[1] = (uint8_t)(n >> 8), hd[2] = (uint8_t)n;
    hd[3] = (uint8_t)type, hd[4] = (uint8_t)flags;
    hd[5] = (uint8_t)((id >> 24) & 0x7f), hd[6] = (uint8_t)(id >> 16), hd[7] = (uint8_t)(id >> 8), hd[8] = (uint8_t)id;
    if ((rc = anet_buf_room(&h->out, 9 + n)) != 0) return rc; /* the whole frame or nothing: never a header alone */
    anet_buf_put(&h->out, hd, 9);
    return n ? anet_buf_put(&h->out, p, n) : ANET_OK;
}

static void be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static int conn_error(anet_h2 *h, uint32_t code, const char *why) {
    if (!h->goaway_sent) {
        uint8_t g[8];
        be32(g, h->last_peer), be32(g + 4, code);
        frame(h, F_GOAWAY, 0, 0, g, 8);
        h->goaway_sent = 1, h->goaway_code = code;
    }
    if (!h->err) anet_copy(h->why, sizeof h->why, why, strlen(why));
    h->err = 1;
    return ANET_ERR_H2;
}

static h2s *find(anet_h2 *h, uint32_t id) {
    h2s *s;
    for (s = h->streams; s; s = s->next)
        if (s->id == id) return s;
    return 0;
}

static void drop(anet_h2 *h, uint32_t id) {
    h2s **pp;
    for (pp = &h->streams; *pp; pp = &(*pp)->next)
        if ((*pp)->id == id) {
            h2s *s = *pp;
            *pp = s->next;
            anet_buf_free(&s->q);
            anet_buf_free(&s->trailers);
            anet_free(s);
            h->active--;
            return;
        }
}

static int emit(anet_h2 *h, int type, uint32_t id, int end, const anet_header *hs, size_t n, const uint8_t *d, size_t len, uint32_t code) {
    anet_h2_event ev;
    memset(&ev, 0, sizeof ev);
    ev.type = type, ev.stream = id, ev.end_stream = end, ev.headers = hs, ev.n_headers = n, ev.data = d, ev.len = len, ev.error_code = code;
    ev.last_stream = h->goaway_last;
    return h->cb ? h->cb(h->ctx, &ev) : 0;
}

/* both ends done and nothing queued: the stream goes */
static void maybe_close(anet_h2 *h, uint32_t id) {
    h2s *s = find(h, id);
    if (s && s->local_done && s->remote_done && !s->q.n) {
        drop(h, id);
        emit(h, ANET_H2_CLOSED, id, 1, 0, 0, 0, 0, 0);
    }
}

static int stream_error(anet_h2 *h, uint32_t id, uint32_t code) {
    uint8_t c[4];
    int rc;
    be32(c, code);
    if ((rc = frame(h, F_RST, 0, id, c, 4)) != 0) return rc;
    if (find(h, id)) {
        drop(h, id);
        emit(h, ANET_H2_RESET, id, 1, 0, 0, 0, 0, code);
    }
    return ANET_OK;
}

static h2s *stream_new(anet_h2 *h, uint32_t id) {
    h2s *s = (h2s *)anet_zalloc(sizeof *s);
    if (!s) return 0;
    s->id = id;
    s->swin = h->peer.initial_window_size;
    /* a peer may send by the default window until it has our SETTINGS: never less than 65535 is enforced */
    s->rwin = h->local.initial_window_size > 65535 ? h->local.initial_window_size : 65535;
    s->next = h->streams, h->streams = s;
    h->active++;
    return s;
}

int anet_h2_new(anet_h2 **out, int server, const anet_h2_settings *st, anet_h2_cb cb, void *ctx) {
    anet_h2 *h;
    uint8_t s[36];
    size_t n = 0;
    int rc;
    if (!out) return ANET_ERR_ARG;
    *out = 0;
    if (!(h = (anet_h2 *)anet_zalloc(sizeof *h))) return ANET_ERR_NOMEM;
    h->server = server, h->cb = cb, h->ctx = ctx;
    settings_default(&h->local, st);
    settings_default(&h->peer, 0);
    if (h->local.initial_window_size > WIN_MAX || h->local.max_frame_size < 16384 || h->local.max_frame_size > 16777215) {
        anet_free(h);
        return ANET_ERR_ARG;
    }
    h->conn_swin = h->conn_rwin = 65535;
    h->next_id = server ? 2 : 1;
    if (anet_hpack_new(&h->enc, 4096) || anet_hpack_new(&h->dec, h->local.header_table_size) ||
        !(h->hs = (anet_header *)anet_alloc(MAX_HEADERS * sizeof *h->hs)) || !(h->store = (char *)anet_alloc(h->local.max_header_list_size + 64))) {
        anet_h2_free(h);
        return ANET_ERR_NOMEM;
    }
    h->enc->update = 0;
#define SET(k, v) (s[n] = 0, s[n + 1] = (uint8_t)(k), be32(s + n + 2, (uint32_t)(v)), n += 6)
    if (!server) SET(2, 0); /* no push */
    SET(3, h->local.max_concurrent_streams);
    SET(4, h->local.initial_window_size);
    if (h->local.max_frame_size != 16384) SET(5, h->local.max_frame_size);
    SET(6, h->local.max_header_list_size);
    if (h->local.header_table_size != 4096) SET(1, h->local.header_table_size);
#undef SET
    rc = server ? ANET_OK : anet_buf_put(&h->out, PREFACE, 24);
    if (!rc) rc = frame(h, F_SETTINGS, 0, 0, s, n);
    if (!rc && h->local.initial_window_size > 65535) { /* the connection window as large as a stream's */
        uint8_t w[4];
        be32(w, h->local.initial_window_size - 65535u);
        h->conn_rwin = h->local.initial_window_size;
        rc = frame(h, F_WINDOW, 0, 0, w, 4);
    }
    if (rc) {
        anet_h2_free(h);
        return rc;
    }
    h->preface = !server;
    *out = h;
    return ANET_OK;
}

void anet_h2_free(anet_h2 *h) {
    if (!h) return;
    while (h->streams) drop(h, h->streams->id);
    anet_hpack_free(h->enc), anet_hpack_free(h->dec);
    anet_buf_free(&h->in), anet_buf_free(&h->out), anet_buf_free(&h->hb);
    anet_free(h->hs), anet_free(h->store);
    anet_free(h);
}

const char *anet_h2_error(const anet_h2 *h) { return h ? h->why : ""; }

void anet_h2_set_ctx(anet_h2 *h, void *ctx) {
    if (h) h->ctx = ctx;
}
uint32_t anet_h2_goaway_code(const anet_h2 *h) { return h ? h->goaway_code : 0; }
size_t anet_h2_active(const anet_h2 *h) { return h ? h->active : 0; }

int anet_h2_broken(const anet_h2 *h) { return h->err; }

int anet_h2_can_open(const anet_h2 *h) {
    return h && !h->err && !h->goaway_recv && !h->goaway_sent && h->active < h->peer.max_concurrent_streams && h->next_id < 0x7fffffffu;
}

size_t anet_h2_queued(const anet_h2 *h, uint32_t id) {
    const h2s *s;
    size_t n;
    if (!h) return 0;
    for (n = h->out.n, s = h->streams; s; s = s->next) {
        if (s->id == id) return s->q.n + (s->q_end && !s->local_done ? 1 : 0);
        n += s->q.n; /* blocks that are all in memory: the sum fits */
    }
    return id ? 0 : n;
}

/* ------------------------------------------------------------------ headers */

static int forbidden(const char *n) {
    return !strcmp(n, "connection") || !strcmp(n, "keep-alive") || !strcmp(n, "proxy-connection") || !strcmp(n, "transfer-encoding") ||
           !strcmp(n, "upgrade");
}

/* RFC 9113 8.2 and 8.3: 1 when well formed. kind: 0 request, 1 response, 2 trailers */
static int check_fields(const anet_header *hs, size_t n, int kind) {
    size_t i;
    int regular = 0, m = 0, s = 0, p = 0, a = 0, st = 0, connect = 0;
    for (i = 0; i < n; i++) {
        const char *nm = hs[i].name, *c;
        if (!nm[0]) return 0;
        for (c = nm + (nm[0] == ':'); *c; c++)
            if ((*c >= 'A' && *c <= 'Z') || !anet_tchar((unsigned char)*c)) return 0; /* upper case or not a token */
        if (nm[0] == ':') {
            if (regular || kind == 2) return 0;
            if (!strcmp(nm, ":method")) m++, connect = !strcmp(hs[i].value, "CONNECT");
            else if (!strcmp(nm, ":scheme")) s++;
            else if (!strcmp(nm, ":path")) {
                p++;
                if (!hs[i].value[0]) return 0;
            } else if (!strcmp(nm, ":authority")) a++;
            else if (!strcmp(nm, ":status")) st++;
            else return 0;
            continue;
        }
        regular = 1;
        if (forbidden(nm) || (!strcmp(nm, "te") && strcmp(hs[i].value, "trailers")) || (kind == 2 && !strcmp(nm, "content-length"))) return 0;
    }
    if (kind == 0) return !st && m == 1 && s <= 1 && p <= 1 && a <= 1 && (connect ? !s && !p && a == 1 : s == 1 && p == 1);
    if (kind == 1) {
        size_t k;
        for (k = 0; k < n && strcmp(hs[k].name, ":status"); k++) {}
        return st == 1 && !m && !s && !p && !a && strlen(hs[k].value) == 3 && hs[k].value[0] >= '1' && hs[k].value[0] <= '5';
    }
    return 1;
}

static int send_block(anet_h2 *h, uint32_t id, const anet_header *hs, size_t n, int end) {
    uint8_t *blk;
    size_t len = 0, off = 0, cap = 16, i;
    int rc, first = 1;
    if (h->err) return ANET_ERR_H2; /* a session past repair sends no more header blocks (anet_h2_response) */
    for (i = 0; i < n; i++) cap += strlen(hs[i].name) + strlen(hs[i].value) + 12; /* the most HPACK can take */
    if (cap > (size_t)BLOCK_MAX * 16) return ANET_ERR_LIMIT;
    if (!(blk = (uint8_t *)anet_alloc(cap))) return ANET_ERR_NOMEM;
    if ((rc = anet_hpack_encode(h->enc, hs, n, 1, blk, cap, &len)) != 0 && rc != ANET_ERR_NOMEM) rc = conn_error(h, E_INTERNAL, "HPACK");
    while (!rc && (first || off < len)) { /* HEADERS, then CONTINUATION frames of at most the peer's frame size */
        size_t k = len - off < h->peer.max_frame_size ? len - off : h->peer.max_frame_size;
        int fl = (off + k == len ? FL_END_HEADERS : 0) | (first && end ? FL_END_STREAM : 0);
        rc = frame(h, first ? F_HEADERS : F_CONT, fl, id, blk + off, k);
        off += k, first = 0;
    }
    anet_free(blk);
    if (rc) h->err = 1; /* the encoder's table moved, or a header block is cut: the peer can no longer follow */
    return rc;
}

static int fields_ok_out(const anet_header *hs, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (!hs[i].name || !hs[i].value || !anet_field_value_ok(hs[i].value)) return 0;
    return 1;
}

int anet_h2_request(anet_h2 *h, const anet_header *hs, size_t n, int end_stream, uint32_t *id) {
    h2s *s;
    int rc;
    if (!h || (!hs && n) || !id || h->server) return ANET_ERR_ARG;
    if (!fields_ok_out(hs, n) || !check_fields(hs, n, 0)) return ANET_ERR_ARG;
    if (!anet_h2_can_open(h)) return h->err ? ANET_ERR_H2 : ANET_ERR_STATE;
    if (!(s = stream_new(h, h->next_id))) return ANET_ERR_NOMEM;
    *id = h->next_id;
    h->next_id += 2;
    if ((rc = send_block(h, *id, hs, n, end_stream)) != 0) {
        drop(h, *id);
        return rc;
    }
    s->local_done = end_stream, s->head_req = !strcmp(anet_header_list_get(hs, n, ":method"), "HEAD");
    return ANET_OK;
}

int anet_h2_response(anet_h2 *h, uint32_t id, const anet_header *hs, size_t n, int end_stream) {
    h2s *s;
    int rc;
    if (!h || (!hs && n) || !h->server) return ANET_ERR_ARG;
    if (!fields_ok_out(hs, n) || !check_fields(hs, n, 1)) return ANET_ERR_ARG;
    if (!(s = find(h, id)) || s->head_sent || s->local_done) return ANET_ERR_STATE;
    if ((rc = send_block(h, id, hs, n, end_stream)) != 0) return rc;
    s->head_sent = 1, s->local_done = end_stream;
    if (end_stream) maybe_close(h, id);
    return ANET_OK;
}

int anet_h2_trailers(anet_h2 *h, uint32_t id, const anet_header *hs, size_t n) {
    h2s *s;
    size_t i;
    int rc = ANET_OK;
    if (!h || (!hs && n) || !fields_ok_out(hs, n) || !check_fields(hs, n, 2)) return ANET_ERR_ARG;
    if (h->err) return ANET_ERR_H2;
    if (!(s = find(h, id)) || s->local_done || s->q_end || (h->server && !s->head_sent)) return ANET_ERR_STATE;
    for (i = 0, s->trailers.n = 0; !rc && i < n; i++) { /* from the start again after a failed try */
        rc = anet_buf_put(&s->trailers, hs[i].name, strlen(hs[i].name) + 1);
        if (!rc) rc = anet_buf_put(&s->trailers, hs[i].value, strlen(hs[i].value) + 1);
    }
    if (rc) return rc;
    s->n_trailers = n, s->q_end = 1;
    return ANET_OK;
}

int anet_h2_data(anet_h2 *h, uint32_t id, const void *data, size_t n, int end_stream) {
    h2s *s;
    int rc;
    if (!h || (!data && n)) return ANET_ERR_ARG;
    if (h->err) return ANET_ERR_H2;
    if (!(s = find(h, id)) || s->local_done || s->q_end || (h->server && !s->head_sent)) return ANET_ERR_STATE;
    if (n && (rc = anet_buf_put(&s->q, data, n)) != 0) return rc;
    if (end_stream) s->q_end = 1;
    return ANET_OK;
}

int anet_h2_reset(anet_h2 *h, uint32_t id, uint32_t code) {
    if (!h || !id) return ANET_ERR_ARG;
    if (!find(h, id)) return ANET_ERR_STATE;
    return stream_error(h, id, code);
}

int anet_h2_ping(anet_h2 *h, const uint8_t opaque[8]) {
    if (!h || !opaque) return ANET_ERR_ARG;
    return frame(h, F_PING, 0, 0, opaque, 8);
}

int anet_h2_goaway(anet_h2 *h, uint32_t code) {
    uint8_t g[8];
    int rc;
    if (!h) return ANET_ERR_ARG;
    if (h->goaway_sent) return ANET_OK;
    be32(g, h->last_peer), be32(g + 4, code);
    if ((rc = frame(h, F_GOAWAY, 0, 0, g, 8)) != 0) return rc;
    h->goaway_sent = 1, h->goaway_code = code;
    return ANET_OK;
}

/* the streams from s on come first now, those before it last */
static void turn(anet_h2 *h, h2s *s) {
    h2s **pp = &h->streams, *first = h->streams;
    if (s == first) return;
    while (*pp != s) pp = &(*pp)->next;
    *pp = 0, h->streams = s;
    while (s->next) s = s->next;
    s->next = first;
}

/* queued DATA (and trailers) as the windows allow, the streams in turn, until most bytes wait in out: the rest
   stays with its stream, where a reset drops it, and the next call goes on with the stream whose turn it is */
static int flush(anet_h2 *h, size_t most) {
    int progress = 1, rc;
    while (progress && !h->err) {
        h2s *s, *next;
        progress = 0;
        for (s = h->streams; s; s = next) {
            uint32_t id = s->id;
            if (h->out.n >= most) {
                turn(h, s);
                return ANET_OK;
            }
            next = s->next;
            if (s->local_done || (h->server && !s->head_sent)) continue;
            if (s->q.n) {
                int64_t can = s->swin < h->conn_swin ? s->swin : h->conn_swin;
                size_t k;
                if (can <= 0) continue;
                k = s->q.n < (size_t)can ? s->q.n : (size_t)can;
                if (k > h->peer.max_frame_size) k = h->peer.max_frame_size;
                if (k > most) k = most;
                if ((rc = frame(h, F_DATA, k == s->q.n && s->q_end && !s->n_trailers ? FL_END_STREAM : 0, id, s->q.p, k)) != 0) return rc;
                s->swin -= (int64_t)k, h->conn_swin -= (int64_t)k;
                h->out_data += 9 + k;
                anet_buf_drop(&s->q, k);
                progress = 1;
                if (!s->q.n && s->q_end && !s->n_trailers) {
                    s->local_done = 1;
                    maybe_close(h, id);
                }
                continue;
            }
            if (s->q_end) {
                if (s->n_trailers) {
                    anet_header t[MAX_HEADERS];
                    const char *p = (const char *)s->trailers.p;
                    size_t i, nt = s->n_trailers;
                    if (nt > MAX_HEADERS) nt = MAX_HEADERS;
                    for (i = 0; i < nt; i++) {
                        t[i].name = p, p += strlen(p) + 1;
                        t[i].value = p, p += strlen(p) + 1;
                    }
                    if ((rc = send_block(h, id, t, nt, 1)) != 0) return rc;
                } else if ((rc = frame(h, F_DATA, FL_END_STREAM, id, 0, 0)) != 0) {
                    return rc;
                }
                s->local_done = 1;
                progress = 1;
                maybe_close(h, id);
            }
        }
    }
    return ANET_OK;
}

int anet_h2_out_most(anet_h2 *h, const uint8_t **p, size_t *n, size_t most) {
    int rc;
    if (!h || !p || !n) return ANET_ERR_ARG;
    rc = flush(h, most);
    *p = h->out.p, *n = h->out.n;
    return rc;
}

int anet_h2_out(anet_h2 *h, const uint8_t **p, size_t *n) { return anet_h2_out_most(h, p, n, (size_t)-1); }

int anet_h2_out_commit(anet_h2 *h, size_t n) {
    if (!h || n > h->out.n) return ANET_ERR_ARG;
    anet_buf_drop(&h->out, n);
    h->out_data -= ANET_MIN(h->out_data, n); /* as if DATA went first: too little of it at worst, the flood check stays safe */
    return ANET_OK;
}

/* ------------------------------------------------------------------ receiving */

static int window_update(anet_h2 *h, uint32_t id, uint32_t inc) {
    uint8_t w[4];
    be32(w, inc);
    return frame(h, F_WINDOW, 0, id, w, 4);
}

static int peer_initiated(const anet_h2 *h, uint32_t id) { return (id & 1) == (h->server ? 1u : 0u); }

/* RFC 9113 8.1.1: content-length well formed, and with a body the DATA add up to it; 1 when malformed */
static int body_len(h2s *s, const anet_header *hs, size_t n, int no_body) {
    uint64_t cl = 0;
    int r = anet_content_length(hs, n, &cl);
    s->want = no_body ? 1 : r > 0 ? cl + 1 : 0; /* no body: a length of 0, whatever the field says */
    return r < 0;
}

static int short_body(const h2s *s) { return s->want && s->rx + 1 != s->want; }

/* an id that was never opened */
static int idle(const anet_h2 *h, uint32_t id) { return peer_initiated(h, id) ? id > h->last_peer : id >= h->next_id; }

static int on_headers_block(anet_h2 *h) {
    uint32_t id = h->hb_stream;
    size_t n;
    int bad, rc, end = h->hb_end;
    h2s *s;
    rc = decode_block(h->dec, h->hb.p, h->hb.n, h->hs, MAX_HEADERS, &n, h->store, h->local.max_header_list_size + 64, &bad);
    h->hb.n = 0, h->hb_active = 0, h->hb_frames = 0;
    if (rc == ANET_ERR_NOMEM) return rc;
    if (rc == ANET_ERR_LIMIT) return conn_error(h, E_CALM, "header list too large");
    if (rc) return conn_error(h, E_COMPRESSION, "HPACK");
    s = find(h, id);
    if (h->server && !s) { /* a request */
        if (!peer_initiated(h, id) || id <= h->last_peer) return conn_error(h, E_PROTOCOL, "bad stream id");
        h->last_peer = id;
        if (h->goaway_sent) return ANET_OK; /* after GOAWAY: new streams ignored */
        if (h->active >= h->local.max_concurrent_streams) return stream_error(h, id, E_REFUSED);
        if (!(s = stream_new(h, id))) return ANET_ERR_NOMEM;
        if (bad || !check_fields(h->hs, n, 0) || body_len(s, h->hs, n, 0)) return stream_error(h, id, E_PROTOCOL);
    } else if (!s) {
        if (idle(h, id) || peer_initiated(h, id)) return conn_error(h, E_PROTOCOL, "idle stream");
        return stream_error(h, id, E_CLOSED);
    } else if (s->remote_done) {
        return stream_error(h, id, E_CLOSED);
    } else if (!h->server && !s->head_got) {
        if (bad || !check_fields(h->hs, n, 1)) return stream_error(h, id, E_PROTOCOL);
        {
            const char *st = anet_header_list_get(h->hs, n, ":status");
            if (st[0] == '1') { /* informational: the final head is still to come */
                if (end || !strcmp(st, "101")) return stream_error(h, id, E_PROTOCOL);
                return ANET_OK;
            }
            if (body_len(s, h->hs, n, s->head_req || !strcmp(st, "204") || !strcmp(st, "304"))) return stream_error(h, id, E_PROTOCOL);
        }
        s->head_got = 1;
    } else if (!end || bad || !check_fields(h->hs, n, 2)) { /* trailers end the stream */
        return stream_error(h, id, E_PROTOCOL);
    }
    if (end && short_body(s)) return stream_error(h, id, E_PROTOCOL); /* the body ends short of its content-length */
    s->remote_done = end;
    rc = emit(h, ANET_H2_HEADERS, id, end, h->hs, n, 0, 0, 0);
    if (end) maybe_close(h, id);
    return rc;
}

static int on_frame(anet_h2 *h, int type, int flags, uint32_t id, const uint8_t *p, size_t len) {
    h2s *s;
    int rc;
    if (h->hb_active && (type != F_CONT || id != h->hb_stream)) return conn_error(h, E_PROTOCOL, "expected CONTINUATION");
    switch (type) {
    case F_DATA: {
        size_t pad = 0, total = len;
        if (!id) return conn_error(h, E_PROTOCOL, "stream 0");
        if (flags & FL_PADDED) {
            if (!len || (pad = p[0]) >= len) return conn_error(h, E_PROTOCOL, "bad padding");
            p++, len -= 1 + pad;
        }
        if ((int64_t)total > h->conn_rwin) return conn_error(h, E_FLOW, "conn window");
        h->conn_rwin -= (int64_t)total;
        h->conn_consumed += (uint32_t)total;
        if (h->conn_consumed >= h->local.initial_window_size / 2 + 1 || h->conn_rwin < 16384) {
            if ((rc = window_update(h, 0, h->conn_consumed)) != 0) return rc;
            h->conn_rwin += h->conn_consumed, h->conn_consumed = 0;
        }
        if (!(s = find(h, id))) {
            if (idle(h, id)) return conn_error(h, E_PROTOCOL, "idle stream");
            return stream_error(h, id, E_CLOSED);
        }
        if (s->remote_done || (!h->server && !s->head_got)) return stream_error(h, id, E_CLOSED);
        if ((int64_t)total > s->rwin) return stream_error(h, id, E_FLOW);
        s->rwin -= (int64_t)total;
        s->consumed += (uint32_t)total;
        s->rx += len;
        if ((s->want && s->rx >= s->want) || ((flags & FL_END_STREAM) && short_body(s))) return stream_error(h, id, E_PROTOCOL); /* past or short of it */
        if (flags & FL_END_STREAM) s->remote_done = 1;
        if (len && (rc = emit(h, ANET_H2_DATA, id, (flags & FL_END_STREAM) != 0, 0, 0, p, len, 0)) != 0) return rc;
        if (!len && (flags & FL_END_STREAM) && (rc = emit(h, ANET_H2_DATA, id, 1, 0, 0, p, 0, 0)) != 0) return rc;
        if ((s = find(h, id)) != 0 && !s->remote_done && s->consumed >= h->local.initial_window_size / 2 + 1) {
            if ((rc = window_update(h, id, s->consumed)) != 0) return rc;
            s->rwin += s->consumed, s->consumed = 0;
        }
        maybe_close(h, id);
        return ANET_OK;
    }
    case F_HEADERS:
        if (!id) return conn_error(h, E_PROTOCOL, "stream 0");
        if (flags & FL_PADDED) {
            size_t pad;
            if (!len || (pad = p[0]) >= len) return conn_error(h, E_PROTOCOL, "bad padding");
            p++, len -= 1 + pad;
        }
        if (flags & FL_PRIORITY) {
            if (len < 5) return conn_error(h, E_FRAME_SIZE, "frame size");
            if ((rd32(p) & 0x7fffffffu) == id) return stream_error(h, id, E_PROTOCOL); /* depends on itself */
            p += 5, len -= 5;
        }
        h->hb.n = 0;
        if ((rc = anet_buf_put(&h->hb, p, len)) != 0) return rc;
        h->hb_stream = id, h->hb_end = (flags & FL_END_STREAM) != 0, h->hb_frames = 0;
        if (flags & FL_END_HEADERS) return on_headers_block(h);
        h->hb_active = 1;
        return ANET_OK;
    case F_CONT:
        if (!h->hb_active) return conn_error(h, E_PROTOCOL, "stray CONTINUATION");
        if (++h->hb_frames > CONT_MAX || h->hb.n + len > BLOCK_MAX) return conn_error(h, E_CALM, "CONTINUATION flood");
        if ((rc = anet_buf_put(&h->hb, p, len)) != 0) return rc;
        if (flags & FL_END_HEADERS) return on_headers_block(h);
        return ANET_OK;
    case F_PRIORITY:
        if (!id) return conn_error(h, E_PROTOCOL, "stream 0");
        if (len != 5) return stream_error(h, id, E_FRAME_SIZE);
        return ANET_OK;
    case F_RST: {
        uint64_t now = anet_now_ms();
        if (!id) return conn_error(h, E_PROTOCOL, "stream 0");
        if (len != 4) return conn_error(h, E_FRAME_SIZE, "frame size");
        if (idle(h, id)) return conn_error(h, E_PROTOCOL, "idle stream");
        if (now - h->rst_t0 > 10000) h->rst_t0 = now, h->rst_n = 0;
        if (++h->rst_n > RST_MAX) return conn_error(h, E_CALM, "rapid reset");
        if (find(h, id)) {
            drop(h, id);
            return emit(h, ANET_H2_RESET, id, 1, 0, 0, 0, 0, rd32(p));
        }
        return ANET_OK;
    }
    case F_SETTINGS: {
        size_t i;
        if (id) return conn_error(h, E_PROTOCOL, "stream frame");
        if (flags & FL_ACK) return len ? conn_error(h, E_FRAME_SIZE, "frame size") : ANET_OK;
        if (len % 6) return conn_error(h, E_FRAME_SIZE, "frame size");
        for (i = 0; i < len; i += 6) {
            unsigned k = (unsigned)p[i] << 8 | p[i + 1];
            uint32_t v = rd32(p + i + 2);
            switch (k) {
            case 1:
                h->peer.header_table_size = v;
                anet_hpack_set_max(h->enc, v);
                break;
            case 2:
                if (v > 1 || (!h->server && v)) return conn_error(h, E_PROTOCOL, "bad setting");
                break;
            case 3: h->peer.max_concurrent_streams = v; break;
            case 4: {
                int64_t delta = (int64_t)v - (int64_t)h->peer.initial_window_size;
                if (v > WIN_MAX) return conn_error(h, E_FLOW, "window overflow");
                for (s = h->streams; s; s = s->next) {
                    s->swin += delta;
                    if (s->swin > WIN_MAX) return conn_error(h, E_FLOW, "window overflow");
                }
                h->peer.initial_window_size = v;
                break;
            }
            case 5:
                if (v < 16384 || v > 16777215) return conn_error(h, E_PROTOCOL, "bad setting");
                h->peer.max_frame_size = v;
                break;
            case 6: h->peer.max_header_list_size = v; break;
            default: break;
            }
        }
        h->settings_seen = 1;
        if ((rc = frame(h, F_SETTINGS, FL_ACK, 0, 0, 0)) != 0) return rc;
        return emit(h, ANET_H2_SETTINGS, 0, 0, 0, 0, 0, 0, 0);
    }
    case F_PUSH: return conn_error(h, E_PROTOCOL, "push refused");
    case F_PING:
        if (id) return conn_error(h, E_PROTOCOL, "stream frame");
        if (len != 8) return conn_error(h, E_FRAME_SIZE, "frame size");
        if (flags & FL_ACK) return emit(h, ANET_H2_PING_ACK, 0, 0, 0, 0, p, 8, 0);
        return frame(h, F_PING, FL_ACK, 0, p, 8);
    case F_GOAWAY: {
        h2s *n2;
        if (id) return conn_error(h, E_PROTOCOL, "stream frame");
        if (len < 8) return conn_error(h, E_FRAME_SIZE, "frame size");
        h->goaway_recv = 1;
        h->goaway_last = rd32(p) & 0x7fffffffu, h->goaway_code = rd32(p + 4);
        if ((rc = emit(h, ANET_H2_GOAWAY, 0, 0, 0, 0, 0, 0, h->goaway_code)) != 0) return rc;
        for (s = h->streams; s; s = n2) { /* our streams past last_stream were never processed */
            n2 = s->next;
            if (!peer_initiated(h, s->id) && s->id > h->goaway_last) {
                uint32_t sid = s->id;
                drop(h, sid);
                emit(h, ANET_H2_RESET, sid, 1, 0, 0, 0, 0, E_REFUSED);
                n2 = h->streams; /* the list changed: start over */
            }
        }
        return ANET_OK;
    }
    case F_WINDOW: {
        uint32_t inc;
        if (len != 4) return conn_error(h, E_FRAME_SIZE, "frame size");
        inc = rd32(p) & 0x7fffffffu;
        if (!id) {
            if (!inc) return conn_error(h, E_PROTOCOL, "zero increment");
            if (h->conn_swin + inc > WIN_MAX) return conn_error(h, E_FLOW, "window overflow");
            h->conn_swin += inc;
            return ANET_OK;
        }
        if (!(s = find(h, id))) return idle(h, id) ? conn_error(h, E_PROTOCOL, "idle stream") : ANET_OK;
        if (!inc) return stream_error(h, id, E_PROTOCOL);
        if (s->swin + inc > WIN_MAX) return stream_error(h, id, E_FLOW);
        s->swin += inc;
        return ANET_OK;
    }
    default: return ANET_OK; /* unknown frame types are ignored */
    }
}

int anet_h2_recv(anet_h2 *h, const void *data, size_t n) {
    size_t off = 0;
    int rc;
    if (!h || (!data && n)) return ANET_ERR_ARG;
    if (h->err) return ANET_ERR_H2;
    if ((rc = anet_buf_put(&h->in, data, n)) != 0) return rc;
    if (!h->preface) {
        size_t k = h->in.n < 24 ? h->in.n : 24;
        if (memcmp(h->in.p, PREFACE, k)) return conn_error(h, E_PROTOCOL, "bad preface");
        if (h->in.n < 24) return ANET_OK;
        h->preface = 1, off = 24;
    }
    while (!h->err && h->in.n - off >= 9) {
        const uint8_t *f = h->in.p + off;
        size_t len = (size_t)f[0] << 16 | (size_t)f[1] << 8 | f[2];
        int type = f[3], flags = f[4];
        uint32_t id = rd32(f + 5) & 0x7fffffffu;
        if (len > h->local.max_frame_size) {
            rc = conn_error(h, E_FRAME_SIZE, "frame size");
            break;
        }
        if (h->in.n - off < 9 + len) break;
        if (!h->settings_seen && type != F_SETTINGS) {
            rc = conn_error(h, E_PROTOCOL, "no SETTINGS");
            break;
        }
        rc = on_frame(h, type, flags, id, f + 9, len);
        off += 9 + len;
        if (rc == ANET_ERR_NOMEM) return rc;
        if (h->out.n - h->out_data > CTRL_MAX + 65536 && !h->err) rc = conn_error(h, E_CALM, "control flood");
        if (rc < 0 || h->err) break;
        rc = ANET_OK;
    }
    anet_buf_drop(&h->in, off);
    return h->err ? ANET_ERR_H2 : rc < 0 ? rc : ANET_OK;
}
