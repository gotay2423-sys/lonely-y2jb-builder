/*
 * Minimal, zero-dependency streaming RFC 1952 (gzip) / RFC 1951 (DEFLATE)
 * decompressor with 32 KiB sliding window and CRC32 verification.
 */
#include "gzip_inflate.h"
#include <string.h>

#define WIN_SIZE 32768
#define WIN_MASK (WIN_SIZE - 1)
#define MAX_BITS 15
#define MAX_LCODES 286
#define MAX_DCODES 30

static uint32_t crc_table[256];
static int crc_ready = 0;

static void crc32_init_table(void) {
    if (crc_ready) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_ready = 1;
}

uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    crc32_init_table();
    crc = ~crc;
    for (size_t i = 0; i < len; i++)
        crc = crc_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return ~crc;
}

typedef struct {
    const uint8_t *src;
    size_t len;
    size_t pos;
    uint32_t bitbuf;
    int bitcnt;

    uint8_t win[WIN_SIZE];
    size_t win_pos;
    uint8_t outbuf[16384];
    size_t out_used;

    gzip_write_fn write_cb;
    void *ctx;
    uint32_t crc;
    uint64_t total_out;
} inf_state_t;

typedef struct {
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[MAX_LCODES];
} huff_t;

static int flush_out(inf_state_t *s) {
    if (s->out_used == 0) return 0;
    s->crc = crc32_update(s->crc, s->outbuf, s->out_used);
    if (s->write_cb(s->outbuf, s->out_used, s->ctx) != 0)
        return -10;
    s->total_out += s->out_used;
    s->out_used = 0;
    return 0;
}

static inline int emit_byte(inf_state_t *s, uint8_t b) {
    s->win[s->win_pos] = b;
    s->win_pos = (s->win_pos + 1) & WIN_MASK;
    s->outbuf[s->out_used++] = b;
    if (s->out_used == sizeof(s->outbuf))
        return flush_out(s);
    return 0;
}

static int get_bits(inf_state_t *s, int n) {
    while (s->bitcnt < n) {
        if (s->pos >= s->len) return -1;
        s->bitbuf |= ((uint32_t)s->src[s->pos++]) << s->bitcnt;
        s->bitcnt += 8;
    }
    int val = (int)(s->bitbuf & ((1u << n) - 1u));
    s->bitbuf >>= n;
    s->bitcnt -= n;
    return val;
}

static int build_huff(huff_t *h, const uint8_t *lengths, int num) {
    uint16_t offs[MAX_BITS + 1];
    memset(h->count, 0, sizeof(h->count));
    for (int i = 0; i < num; i++) {
        if (lengths[i] > MAX_BITS) return -1;
        h->count[lengths[i]]++;
    }
    if (h->count[0] == num) return 0;

    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0) return -1;
    }

    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++)
        offs[len + 1] = offs[len] + h->count[len];

    for (int i = 0; i < num; i++) {
        if (lengths[i] != 0)
            h->symbol[offs[lengths[i]]++] = (uint16_t)i;
    }
    return 0;
}

static int decode_huff(inf_state_t *s, const huff_t *h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAX_BITS; len++) {
        int bit = get_bits(s, 1);
        if (bit < 0) return -1;
        code |= bit;
        int count = h->count[len];
        if (code - count < first)
            return h->symbol[index + (code - first)];
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return -1;
}

static int inflate_codes(inf_state_t *s, const huff_t *lcode, const huff_t *dcode) {
    static const uint16_t lens[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t lext[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t dists[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,
        8193,12289,16385,24577
    };
    static const uint8_t dext[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    for (;;) {
        int sym = decode_huff(s, lcode);
        if (sym < 0) return -2;
        if (sym < 256) {
            int rc = emit_byte(s, (uint8_t)sym);
            if (rc != 0) return rc;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29) return -3;
            int extra = get_bits(s, lext[sym]);
            if (extra < 0) return -2;
            int length = lens[sym] + extra;

            int dsym = decode_huff(s, dcode);
            if (dsym < 0 || dsym >= 30) return -4;
            int dextra = get_bits(s, dext[dsym]);
            if (dextra < 0) return -2;
            int dist = dists[dsym] + dextra;

            for (int i = 0; i < length; i++) {
                uint8_t b = s->win[(s->win_pos - (size_t)dist) & WIN_MASK];
                int rc = emit_byte(s, b);
                if (rc != 0) return rc;
            }
        }
    }
}

static int inflate_stored(inf_state_t *s) {
    s->bitbuf = 0;
    s->bitcnt = 0;
    if (s->pos + 4 > s->len) return -2;
    uint16_t len = (uint16_t)s->src[s->pos] | ((uint16_t)s->src[s->pos + 1] << 8);
    uint16_t nlen = (uint16_t)s->src[s->pos + 2] | ((uint16_t)s->src[s->pos + 3] << 8);
    s->pos += 4;
    if ((uint16_t)~len != nlen) return -5;
    if (s->pos + len > s->len) return -2;
    for (uint16_t i = 0; i < len; i++) {
        int rc = emit_byte(s, s->src[s->pos++]);
        if (rc != 0) return rc;
    }
    return 0;
}

static int inflate_fixed(inf_state_t *s) {
    uint8_t lengths[288];
    huff_t lcode, dcode;
    int i;
    for (i = 0; i < 144; i++) lengths[i] = 8;
    for (; i < 256; i++) lengths[i] = 9;
    for (; i < 280; i++) lengths[i] = 7;
    for (; i < 288; i++) lengths[i] = 8;
    build_huff(&lcode, lengths, 288);
    for (i = 0; i < 30; i++) lengths[i] = 5;
    build_huff(&dcode, lengths, 30);
    return inflate_codes(s, &lcode, &dcode);
}

static int inflate_dynamic(inf_state_t *s) {
    static const uint8_t order[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };
    int nlen = get_bits(s, 5) + 257;
    int ndist = get_bits(s, 5) + 1;
    int ncode = get_bits(s, 4) + 4;
    if (nlen > MAX_LCODES || ndist > MAX_DCODES) return -6;

    uint8_t lengths[MAX_LCODES + MAX_DCODES];
    memset(lengths, 0, sizeof(lengths));
    for (int i = 0; i < ncode; i++) {
        int b = get_bits(s, 3);
        if (b < 0) return -2;
        lengths[order[i]] = (uint8_t)b;
    }
    huff_t ccode;
    if (build_huff(&ccode, lengths, 19) != 0) return -6;

    int idx = 0;
    while (idx < nlen + ndist) {
        int sym = decode_huff(s, &ccode);
        if (sym < 0) return -6;
        if (sym < 16) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            uint8_t rep = 0;
            int count = 0;
            if (sym == 16) {
                if (idx == 0) return -6;
                rep = lengths[idx - 1];
                count = 3 + get_bits(s, 2);
            } else if (sym == 17) {
                count = 3 + get_bits(s, 3);
            } else {
                count = 11 + get_bits(s, 7);
            }
            if (idx + count > nlen + ndist) return -6;
            while (count-- > 0) lengths[idx++] = rep;
        }
    }

    huff_t lcode, dcode;
    if (build_huff(&lcode, lengths, nlen) != 0) return -6;
    if (build_huff(&dcode, lengths + nlen, ndist) != 0) return -6;
    return inflate_codes(s, &lcode, &dcode);
}

int gzip_inflate_to_cb(const uint8_t *src, size_t src_len,
                       gzip_write_fn write_cb, void *ctx,
                       uint64_t *out_bytes) {
    if (!src || src_len < 18) return -1;
    if (src[0] != 0x1F || src[1] != 0x8B || src[2] != 8) return -1;

    uint8_t flg = src[3];
    size_t pos = 10;
    if (flg & 4) { /* FEXTRA */
        if (pos + 2 > src_len) return -1;
        uint16_t xlen = (uint16_t)src[pos] | ((uint16_t)src[pos + 1] << 8);
        pos += 2 + xlen;
    }
    if (flg & 8) { /* FNAME */
        while (pos < src_len && src[pos] != 0) pos++;
        pos++;
    }
    if (flg & 16) { /* FCOMMENT */
        while (pos < src_len && src[pos] != 0) pos++;
        pos++;
    }
    if (flg & 2) { /* FHCRC */
        pos += 2;
    }
    if (pos + 8 > src_len) return -1;

    inf_state_t s;
    memset(&s, 0, sizeof(s));
    s.src = src;
    s.len = src_len - 8;
    s.pos = pos;
    s.write_cb = write_cb;
    s.ctx = ctx;

    int last = 0;
    while (!last) {
        last = get_bits(&s, 1);
        int btype = get_bits(&s, 2);
        if (last < 0 || btype < 0) return -2;
        int rc = 0;
        if (btype == 0) rc = inflate_stored(&s);
        else if (btype == 1) rc = inflate_fixed(&s);
        else if (btype == 2) rc = inflate_dynamic(&s);
        else return -7;
        if (rc != 0) return rc;
    }

    int frc = flush_out(&s);
    if (frc != 0) return frc;

    /* Verify gzip trailer CRC32 + ISIZE */
    const uint8_t *tr = src + src_len - 8;
    uint32_t exp_crc = (uint32_t)tr[0] | ((uint32_t)tr[1] << 8) |
                       ((uint32_t)tr[2] << 16) | ((uint32_t)tr[3] << 24);
    uint32_t exp_isize = (uint32_t)tr[4] | ((uint32_t)tr[5] << 8) |
                         ((uint32_t)tr[6] << 16) | ((uint32_t)tr[7] << 24);
    if (s.crc != exp_crc) return -8;
    if ((uint32_t)(s.total_out & 0xFFFFFFFFu) != exp_isize) return -9;

    if (out_bytes) *out_bytes = s.total_out;
    return 0;
}
