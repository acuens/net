/*
 * anet_inflate.c - RFC 1951 inflate with RFC 1950 (zlib, Adler-32) and RFC 1952 (gzip, CRC-32 and
 * size, members one after another) as a stream: any split of the input and any size of the
 * output buffer, every state resumable. Canonical Huffman decoding a bit at a time (as zlib's
 * puff): over-subscribed codes refused, incomplete ones only where RFC 1951 allows a single code.
 * Distances never reach before the first byte; more output than max_out is ANET_ERR_LIMIT (no
 * decompression bomb grows past the caller's limit).
 */
#include "anet_internal.h"

enum {
    S_DETECT, S_GZ_HEAD, S_GZ_XLEN, S_GZ_EXTRA, S_GZ_NAME, S_GZ_COMMENT, S_GZ_HCRC, S_ZHEAD, S_BLOCK, S_STORED, S_RAWCOPY, S_DYN,
    S_CLENS, S_LENS, S_LENS_X, S_SYM, S_LEN_X, S_DIST, S_DIST_X, S_MATCH, S_TRAIL, S_GZ_NEXT, S_END
};

typedef struct huff {
    short count[16];
    short sym[288];
} huff;

struct anet_inflate {
    int format, st, fmt_now; /* fmt_now: what AUTO turned out to be */
    uint64_t max_out, total;
    uint32_t bitbuf;
    int bitcnt;
    const uint8_t *in;
    size_t in_n, ip;
    uint8_t hdr[10];
    int hpos, gflags;
    uint32_t xlen, stored_left;
    int final;
    huff lit, dist, cl;
    int hlit, hdist, hclen, nlen, rep_sym;
    uint8_t lens[320];
    int mlen, mdist, sym;
    uint32_t crc, adler, msize;
    uint8_t trail[8];
    int tpos;
    uint32_t wpos, whave;
    uint8_t win[32768];
};

/* ------------------------------------------------------------------ checksums */

static const uint32_t CRC16[16] = {0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu, 0x76dc4190u, 0x6b6b51f4u, 0x4db26158u, 0x5005713cu,
                                   0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu, 0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu};

uint32_t anet_crc32(uint32_t crc, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    crc = ~crc;
    while (n--) {
        crc ^= *p++;
        crc = CRC16[crc & 15] ^ (crc >> 4);
        crc = CRC16[crc & 15] ^ (crc >> 4);
    }
    return ~crc;
}

uint32_t anet_adler32(uint32_t adler, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t a = adler & 0xffff, b = adler >> 16;
    while (n) {
        size_t k = n > 5552 ? 5552 : n;
        n -= k;
        while (k--) a += *p++, b += a;
        a %= 65521u, b %= 65521u;
    }
    return b << 16 | a;
}

/* ------------------------------------------------------------------ bits */

static int need(anet_inflate *z, int n) {
    while (z->bitcnt < n) {
        if (z->ip >= z->in_n) return 0;
        z->bitbuf |= (uint32_t)z->in[z->ip++] << z->bitcnt;
        z->bitcnt += 8;
    }
    return 1;
}

static uint32_t take(anet_inflate *z, int n) {
    uint32_t v = z->bitbuf & ((1u << n) - 1u);
    z->bitbuf >>= n;
    z->bitcnt -= n;
    return v;
}

/* a whole byte (after align): 1, or 0 when the input is used up */
static int byte_in(anet_inflate *z, uint8_t *b) {
    if (z->bitcnt >= 8) {
        *b = (uint8_t)take(z, 8);
        return 1;
    }
    if (z->ip >= z->in_n) return 0;
    *b = z->in[z->ip++];
    return 1;
}

static void align(anet_inflate *z) { take(z, z->bitcnt & 7); }

/* lengths to a canonical code: < 0 over-subscribed, 0 complete, > 0 incomplete */
static int build(huff *h, const uint8_t *len, int n) {
    short offs[16];
    int i, left = 1;
    memset(h->count, 0, sizeof h->count);
    for (i = 0; i < n; i++) h->count[len[i]]++;
    if (h->count[0] == n) return 0; /* no codes: complete, and no symbol can be decoded */
    for (i = 1; i < 16; i++) {
        left <<= 1;
        left -= h->count[i];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (i = 1; i < 15; i++) offs[i + 1] = (short)(offs[i] + h->count[i]);
    for (i = 0; i < n; i++)
        if (len[i]) h->sym[offs[len[i]]++] = (short)i;
    return left;
}

/* 1 with *sym, 0 for more input, -1 for a code that does not exist */
static int decode(anet_inflate *z, const huff *h, int *sym) {
    int len, code = 0, first = 0, index = 0, avail;
    uint32_t bits;
    need(z, 15);
    bits = z->bitbuf, avail = z->bitcnt;
    for (len = 1; len < 16; len++) {
        int count;
        if (len > avail) return 0;
        code |= (int)(bits & 1u);
        bits >>= 1;
        count = h->count[len];
        if (code - count < first) {
            *sym = h->sym[index + (code - first)];
            take(z, len);
            return 1;
        }
        index += count, first += count;
        first <<= 1, code <<= 1;
    }
    return -1;
}

static void fixed_tables(anet_inflate *z) {
    int i;
    for (i = 0; i < 144; i++) z->lens[i] = 8;
    for (; i < 256; i++) z->lens[i] = 9;
    for (; i < 280; i++) z->lens[i] = 7;
    for (; i < 288; i++) z->lens[i] = 8;
    build(&z->lit, z->lens, 288);
    for (i = 0; i < 30; i++) z->lens[i] = 5;
    build(&z->dist, z->lens, 30);
}

static const short LBASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t LEXT[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const short DBASE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
                                12289, 16385, 24577};
static const uint8_t DEXT[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static const uint8_t CLORD[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};

/* ------------------------------------------------------------------ the stream */

int anet_inflate_new(anet_inflate **out, int format, uint64_t max_out) {
    anet_inflate *z;
    if (!out || format < ANET_INFLATE_RAW || format > ANET_INFLATE_AUTO) return ANET_ERR_ARG;
    *out = 0;
    if (!(z = (anet_inflate *)anet_alloc(sizeof *z))) return ANET_ERR_NOMEM;
    memset(z, 0, offsetof(anet_inflate, win)); /* the window needs no zeroing */
    z->format = format, z->max_out = max_out;
    z->fmt_now = format;
    z->st = format == ANET_INFLATE_GZIP ? S_GZ_HEAD : format == ANET_INFLATE_ZLIB ? S_ZHEAD : format == ANET_INFLATE_AUTO ? S_DETECT : S_BLOCK;
    z->adler = 1;
    *out = z;
    return ANET_OK;
}

void anet_inflate_free(anet_inflate *z) { anet_free(z); }
uint64_t anet_inflate_total(const anet_inflate *z) { return z ? z->total : 0; }

#define FAIL(z) return ((z)->st = S_END, (z)->final = -1, ANET_ERR_DECOMPRESS)

/* one byte out (room was checked): into the output and the window, under max_out */
static int emit(anet_inflate *z, uint8_t *out, size_t *o, uint8_t c) {
    if (z->max_out && z->total >= z->max_out) return ANET_ERR_LIMIT;
    out[(*o)++] = c, z->win[z->wpos++ & 32767u] = c, z->total++;
    if (z->whave < 32768u) z->whave++;
    return ANET_OK;
}

static void sums(anet_inflate *z, const uint8_t *p, size_t n) {
    if (!n) return;
    if (z->fmt_now == ANET_INFLATE_GZIP) z->crc = anet_crc32(z->crc, p, n);
    else if (z->fmt_now == ANET_INFLATE_ZLIB) z->adler = anet_adler32(z->adler, p, n);
    z->msize += (uint32_t)n;
}

int anet_inflate_run(anet_inflate *z, const void *in, size_t n, size_t *used, void *outp, size_t cap, size_t *made) {
    uint8_t *out = (uint8_t *)outp;
    size_t o = 0, ck = 0; /* ck: where output not yet in the checksum starts */
    int rc = ANET_OK;
    if (used) *used = 0;
    if (made) *made = 0;
    if (!z || (!in && n) || (!outp && cap)) return ANET_ERR_ARG;
    if (z->final < 0) return z->final == -2 ? ANET_ERR_LIMIT : ANET_ERR_DECOMPRESS;
    z->in = (const uint8_t *)in, z->in_n = n, z->ip = 0;
    for (;;) {
        uint8_t b;
        int sym, r;
        switch (z->st) {
        case S_DETECT:
            if (!need(z, 16)) goto out;
            if ((z->bitbuf & 0xffff) == 0x8b1f) {
                z->fmt_now = ANET_INFLATE_GZIP, z->st = S_GZ_HEAD;
            } else {
                uint32_t cmf = z->bitbuf & 0xff, flg = (z->bitbuf >> 8) & 0xff;
                if ((cmf & 15) == 8 && (cmf >> 4) <= 7 && (cmf * 256 + flg) % 31 == 0) z->fmt_now = ANET_INFLATE_ZLIB, z->st = S_ZHEAD;
                else z->fmt_now = ANET_INFLATE_RAW, z->st = S_BLOCK;
            }
            continue;
        case S_GZ_HEAD:
            while (z->hpos < 10) {
                if (!byte_in(z, &b)) goto out;
                z->hdr[z->hpos++] = b;
            }
            if (z->hdr[0] != 0x1f || z->hdr[1] != 0x8b || z->hdr[2] != 8 || (z->hdr[3] & 0xe0)) FAIL(z);
            z->gflags = z->hdr[3], z->hpos = 0, z->xlen = 0;
            z->crc = 0, z->msize = 0, z->wpos = z->whave = 0;
            z->st = S_GZ_XLEN;
            continue;
        case S_GZ_XLEN:
            if (z->gflags & 4) {
                while (z->hpos < 2) {
                    if (!byte_in(z, &b)) goto out;
                    z->xlen |= (uint32_t)b << (8 * z->hpos++);
                }
            }
            z->st = S_GZ_EXTRA;
            continue;
        case S_GZ_EXTRA:
            if (z->gflags & 4)
                while (z->xlen) {
                    if (!byte_in(z, &b)) goto out;
                    z->xlen--;
                }
            z->st = S_GZ_NAME, z->hpos = 0;
            continue;
        case S_GZ_NAME:
        case S_GZ_COMMENT:
            if (z->gflags & (z->st == S_GZ_NAME ? 8 : 16)) {
                for (;;) {
                    if (!byte_in(z, &b)) goto out;
                    if (!b) break;
                    if (++z->xlen > 65536) FAIL(z); /* a name or comment that never ends */
                }
                z->xlen = 0;
            }
            z->st = z->st == S_GZ_NAME ? S_GZ_COMMENT : S_GZ_HCRC;
            continue;
        case S_GZ_HCRC:
            if (z->gflags & 2)
                while (z->hpos < 2) {
                    if (!byte_in(z, &b)) goto out;
                    z->hpos++;
                }
            z->hpos = 0, z->st = S_BLOCK;
            continue;
        case S_ZHEAD:
            if (!need(z, 16)) goto out;
            {
                uint32_t cmf = take(z, 8), flg = take(z, 8);
                if ((cmf & 15) != 8 || (cmf >> 4) > 7 || (cmf * 256 + flg) % 31 || (flg & 0x20)) FAIL(z); /* no preset dictionary */
            }
            z->adler = 1, z->msize = 0, z->st = S_BLOCK;
            continue;
        case S_BLOCK:
            if (z->final == 1) {
                z->st = z->fmt_now == ANET_INFLATE_RAW ? S_END : S_TRAIL;
                align(z);
                z->tpos = 0;
                continue;
            }
            if (!need(z, 3)) goto out;
            z->final = (int)take(z, 1);
            switch (take(z, 2)) {
            case 0: align(z), z->st = S_STORED, z->tpos = 0; break;
            case 1: fixed_tables(z), z->st = S_SYM; break;
            case 2: z->st = S_DYN; break;
            default: FAIL(z);
            }
            continue;
        case S_STORED:
            while (z->tpos < 4) {
                if (!byte_in(z, &b)) goto out;
                z->trail[z->tpos++] = b;
            }
            z->stored_left = (uint32_t)z->trail[0] | (uint32_t)z->trail[1] << 8;
            if ((z->stored_left ^ ((uint32_t)z->trail[2] | (uint32_t)z->trail[3] << 8)) != 0xffffu) FAIL(z);
            z->st = S_RAWCOPY;
            continue;
        case S_RAWCOPY:
            while (z->stored_left) {
                if (o == cap || !byte_in(z, &b)) goto out;
                if ((rc = emit(z, out, &o, b)) != 0) goto out;
                z->stored_left--;
            }
            z->st = S_BLOCK;
            continue;
        case S_DYN:
            if (!need(z, 14)) goto out;
            z->hlit = (int)take(z, 5) + 257, z->hdist = (int)take(z, 5) + 1, z->hclen = (int)take(z, 4) + 4;
            if (z->hlit > 286 || z->hdist > 30) FAIL(z);
            memset(z->lens, 0, sizeof z->lens);
            z->nlen = 0, z->st = S_CLENS;
            continue;
        case S_CLENS:
            while (z->nlen < z->hclen) {
                if (!need(z, 3)) goto out;
                z->lens[CLORD[z->nlen++]] = (uint8_t)take(z, 3);
            }
            if (build(&z->cl, z->lens, 19) != 0) FAIL(z); /* the code length code must be complete */
            memset(z->lens, 0, sizeof z->lens);
            z->nlen = 0, z->st = S_LENS;
            continue;
        case S_LENS:
            while (z->nlen < z->hlit + z->hdist) {
                if ((r = decode(z, &z->cl, &sym)) == 0) goto out;
                if (r < 0) FAIL(z);
                if (sym < 16) {
                    z->lens[z->nlen++] = (uint8_t)sym;
                    continue;
                }
                z->rep_sym = sym, z->st = S_LENS_X;
                break;
            }
            if (z->st == S_LENS_X) continue;
            if (!z->lens[256]) FAIL(z); /* no end-of-block code */
            r = build(&z->lit, z->lens, z->hlit);
            if (r < 0 || (r > 0 && z->hlit != z->lit.count[0] + z->lit.count[1])) FAIL(z); /* incomplete: one 1-bit code only */
            r = build(&z->dist, z->lens + z->hlit, z->hdist);
            if (r < 0 || (r > 0 && z->hdist != z->dist.count[0] + z->dist.count[1])) FAIL(z);
            z->st = S_SYM;
            continue;
        case S_LENS_X: {
            int k, rep, v = 0;
            int bits = z->rep_sym == 16 ? 2 : z->rep_sym == 17 ? 3 : 7;
            if (!need(z, bits)) goto out;
            rep = (int)take(z, bits) + (z->rep_sym == 16 ? 3 : z->rep_sym == 17 ? 3 : 11);
            if (z->rep_sym == 16) {
                if (!z->nlen) FAIL(z);
                v = z->lens[z->nlen - 1];
            }
            if (z->nlen + rep > z->hlit + z->hdist) FAIL(z);
            for (k = 0; k < rep; k++) z->lens[z->nlen++] = (uint8_t)v;
            z->st = S_LENS;
            continue;
        }
        case S_SYM:
            if (o == cap) goto out;
            if ((r = decode(z, &z->lit, &sym)) == 0) goto out;
            if (r < 0) FAIL(z);
            if (sym < 256) {
                if ((rc = emit(z, out, &o, (uint8_t)sym)) != 0) goto out;
                continue;
            }
            if (sym == 256) {
                z->st = S_BLOCK;
                continue;
            }
            if (sym > 285) FAIL(z);
            z->sym = sym - 257, z->st = S_LEN_X;
            continue;
        case S_LEN_X:
            if (!need(z, LEXT[z->sym])) goto out;
            z->mlen = LBASE[z->sym] + (int)take(z, LEXT[z->sym]);
            z->st = S_DIST;
            continue;
        case S_DIST:
            if ((r = decode(z, &z->dist, &sym)) == 0) goto out;
            if (r < 0 || sym > 29) FAIL(z);
            z->sym = sym, z->st = S_DIST_X;
            continue;
        case S_DIST_X:
            if (!need(z, DEXT[z->sym])) goto out;
            z->mdist = DBASE[z->sym] + (int)take(z, DEXT[z->sym]);
            if ((uint32_t)z->mdist > z->whave) FAIL(z); /* before the first byte */
            z->st = S_MATCH;
            continue;
        case S_MATCH:
            while (z->mlen) {
                if (o == cap) goto out;
                if ((rc = emit(z, out, &o, z->win[(z->wpos - (uint32_t)z->mdist) & 32767u])) != 0) goto out;
                z->mlen--;
            }
            z->st = S_SYM;
            continue;
        case S_TRAIL: {
            int want = z->fmt_now == ANET_INFLATE_GZIP ? 8 : 4;
            while (z->tpos < want) {
                if (!byte_in(z, &b)) goto out;
                z->trail[z->tpos++] = b;
            }
            sums(z, out + ck, o - ck), ck = o;
            if (z->fmt_now == ANET_INFLATE_GZIP) {
                uint32_t c = (uint32_t)z->trail[0] | (uint32_t)z->trail[1] << 8 | (uint32_t)z->trail[2] << 16 | (uint32_t)z->trail[3] << 24;
                uint32_t s = (uint32_t)z->trail[4] | (uint32_t)z->trail[5] << 8 | (uint32_t)z->trail[6] << 16 | (uint32_t)z->trail[7] << 24;
                if (c != z->crc || s != z->msize) FAIL(z);
                z->st = S_GZ_NEXT;
            } else {
                uint32_t a = (uint32_t)z->trail[0] << 24 | (uint32_t)z->trail[1] << 16 | (uint32_t)z->trail[2] << 8 | z->trail[3];
                if (a != z->adler) FAIL(z);
                z->st = S_END;
            }
            continue;
        }
        case S_GZ_NEXT:
            if (z->bitcnt < 8 && z->ip >= z->in_n) {
                rc = ANET_CLOSED;
                goto out;
            }
            if (!byte_in(z, &b)) goto out;
            /* another member must follow: its first byte now, the rest through S_GZ_HEAD */
            if (b != 0x1f) FAIL(z);
            z->hdr[0] = b, z->hpos = 1, z->final = 0, z->st = S_GZ_HEAD;
            continue;
        default: /* S_END */
            if (z->bitcnt >= 8 || z->ip < z->in_n) FAIL(z); /* bytes after the end */
            rc = ANET_CLOSED;
            goto out;
        }
    }
out:
    sums(z, out + ck, o - ck);
    if (rc == ANET_ERR_LIMIT) z->final = -2, z->st = S_END;
    if (used) *used = z->ip;
    if (made) *made = o;
    z->in = 0;
    return rc;
}

int anet_inflate_finish(anet_inflate *z) {
    if (!z || z->final < 0) return ANET_ERR_DECOMPRESS;
    return z->st == S_END || z->st == S_GZ_NEXT ? ANET_OK : ANET_ERR_DECOMPRESS;
}

int anet_inflate_buf(int format, const void *in, size_t n, uint64_t max_out, uint8_t **out, size_t *len) {
    anet_inflate *z;
    anet_buf b;
    size_t off = 0;
    int rc;
    if (!out || !len || (!in && n)) return ANET_ERR_ARG;
    *out = 0, *len = 0;
    if ((rc = anet_inflate_new(&z, format, max_out)) != 0) return rc;
    memset(&b, 0, sizeof b);
    for (;;) {
        size_t used, made;
        if ((rc = anet_buf_room(&b, 65536)) != 0) break;
        rc = anet_inflate_run(z, (const uint8_t *)in + off, n - off, &used, b.p + b.n, b.cap - b.n - 1, &made);
        off += used, b.n += made;
        if (rc < 0) break;
        if (rc == ANET_CLOSED && off == n) {
            rc = ANET_OK;
            break;
        }
        if (!used && !made) {
            rc = anet_inflate_finish(z);
            break;
        }
    }
    anet_inflate_free(z);
    if (rc) {
        anet_buf_free(&b);
        return rc;
    }
    if (!b.p && (rc = anet_buf_room(&b, 0)) != 0) return rc;
    b.p[b.n] = 0;
    *out = b.p, *len = b.n;
    return ANET_OK;
}
