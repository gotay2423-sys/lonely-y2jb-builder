#ifndef GZIP_INFLATE_H
#define GZIP_INFLATE_H

#include <stddef.h>
#include <stdint.h>

typedef int (*gzip_write_fn)(const uint8_t *data, size_t len, void *ctx);

/*
 * Stream-decompresses a gzip buffer (RFC 1952 + RFC 1951 DEFLATE) directly
 * into a write callback using a fixed 32 KiB sliding window, verifying CRC32
 * and ISIZE against the gzip trailer.
 *
 * Returns 0 on success, negative error code on failure.
 */
int gzip_inflate_to_cb(const uint8_t *src, size_t src_len,
                       gzip_write_fn write_cb, void *ctx,
                       uint64_t *out_bytes);

uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len);

#endif
