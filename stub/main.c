/*
 * Lonely Y2JB Installer Stub (PS5)
 *
 * Reads an embedded LNYB bundle mapped via an appended PT_LOAD segment,
 * verifies CRC32 checksums, detects installed YouTube apps (PPSA01650 US,
 * PPSA01651 EU, PPSA01652 Asia), backs up any existing download0.dat once,
 * streams-inflates download0.dat.gz atomically, and installs the selected
 * autoload.txt + ELF payloads to /data/ps5_autoloader[_TITLE_ID]/.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gzip_inflate.h"

extern const uint8_t __ehdr_start[];

typedef struct notify_request {
    char useless1[45];
    char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

/* Patched by browser JS when packing a custom installer ELF */
typedef struct __attribute__((packed)) {
    char magic[8];          /* "LNYBANC1" */
    uint64_t bundle_vaddr;  /* Relative offset from __ehdr_start */
    uint64_t bundle_size;   /* Total byte length of LNYB bundle */
} lonely_anchor_t;

__attribute__((used, section(".data")))
volatile lonely_anchor_t g_lonely_anchor = {
    .magic = {'L','N','Y','B','A','N','C','1'},
    .bundle_vaddr = 0,
    .bundle_size = 0,
};

/* Binary LNYB bundle format (little-endian) */
typedef struct __attribute__((packed)) {
    char magic[8];           /* "LNYB0001" */
    char target_region[16];  /* "AUTO", "PPSA01650", "PPSA01651", or "PPSA01652" */
    uint32_t flags;          /* bit 0: install download0.dat */
    uint32_t download0_off;
    uint32_t download0_len;
    uint32_t download0_crc;
    uint32_t autoload_off;
    uint32_t autoload_len;
    uint32_t autoload_crc;
    uint32_t payload_count;
} lnyb_header_t;

typedef struct __attribute__((packed)) {
    char filename[64];
    uint32_t offset;
    uint32_t length;
    uint32_t crc32;
    uint32_t reserved;
} lnyb_payload_t;

static void notify(const char *msg) {
    notify_request_t req;
    memset(&req, 0, sizeof(req));
    snprintf(req.message, sizeof(req.message), "%s", msg);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static int path_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static int path_exists_nonempty(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0;
}

static int mkdir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0777);
            *p = '/';
        }
    }
    if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, buf + done, len - done);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t len) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0) return -1;
    int rc = write_all_fd(fd, data, len);
    close(fd);
    if (rc != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int copy_file_once(const char *src_path, const char *dst_path) {
    if (path_exists(dst_path) || !path_exists(src_path))
        return 0;
    int in_fd = open(src_path, O_RDONLY);
    if (in_fd < 0) return -1;
    int out_fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (out_fd < 0) {
        close(in_fd);
        return -1;
    }
    uint8_t buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        if (write_all_fd(out_fd, buf, (size_t)n) != 0) {
            rc = -1;
            break;
        }
    }
    if (n < 0) rc = -1;
    close(in_fd);
    close(out_fd);
    if (rc != 0) unlink(dst_path);
    return rc;
}

static int copy_file_atomic(const char *src_path, const char *dst_path) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dst_path);
    int in_fd = open(src_path, O_RDONLY);
    if (in_fd < 0) return -1;
    int out_fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (out_fd < 0) {
        close(in_fd);
        return -1;
    }
    uint8_t buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        if (write_all_fd(out_fd, buf, (size_t)n) != 0) {
            rc = -1;
            break;
        }
    }
    if (n < 0) rc = -1;
    close(in_fd);
    close(out_fd);
    if (rc != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, dst_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

/* Avoid mid-boot v1 -> v2 self-re-exec panics: keep /data/nexHEN/latest.elf
 * as the single source of truth (seeding it only on fresh installs) and point
 * ps5_autoloader's nexHEN-PS5.elf at it via symlink (with atomic copy fallback). */
static int install_nexhen_payload(const char *ppath, const uint8_t *data, size_t len) {
    static const char *NEXHEN_LATEST = "/data/nexHEN/latest.elf";
    if (mkdir_p("/data/nexHEN") == 0 && !path_exists_nonempty(NEXHEN_LATEST)) {
        write_file_atomic(NEXHEN_LATEST, data, len);
    }
    if (path_exists_nonempty(NEXHEN_LATEST)) {
        unlink(ppath);
        if (symlink(NEXHEN_LATEST, ppath) == 0)
            return 0;
        if (copy_file_atomic(NEXHEN_LATEST, ppath) == 0)
            return 0;
    }
    return write_file_atomic(ppath, data, len);
}

static int fd_write_cb(const uint8_t *data, size_t len, void *ctx) {
    int fd = *(int *)ctx;
    return write_all_fd(fd, data, len);
}

static int install_download0(const char *title_id, const uint8_t *gz_data, size_t gz_len) {
    char dir[256], dst[320], bak[320], tmp[320];
    snprintf(dir, sizeof(dir), "/user/download/%s", title_id);
    snprintf(dst, sizeof(dst), "%s/download0.dat", dir);
    snprintf(bak, sizeof(bak), "%s/download0.dat.bak", dir);
    snprintf(tmp, sizeof(tmp), "%s/download0.dat.tmp", dir);

    if (mkdir_p(dir) != 0) return -1;
    copy_file_once(dst, bak);

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0) return -2;

    uint64_t written = 0;
    int rc = gzip_inflate_to_cb(gz_data, gz_len, fd_write_cb, &fd, &written);
    close(fd);
    if (rc != 0 || written == 0) {
        unlink(tmp);
        return -3;
    }
    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        return -4;
    }
    return 0;
}

static int is_youtube_installed(const char *title_id) {
    char p1[256], p2[256];
    snprintf(p1, sizeof(p1), "/user/app/%s", title_id);
    snprintf(p2, sizeof(p2), "/user/download/%s", title_id);
    return path_exists(p1) || path_exists(p2);
}

int main(void) {
    static const char *ALL_TITLES[3] = {"PPSA01650", "PPSA01651", "PPSA01652"};

    if (g_lonely_anchor.bundle_vaddr == 0 || g_lonely_anchor.bundle_size < sizeof(lnyb_header_t)) {
        notify("Lonely Y2JB: No embedded bundle found in installer ELF.");
        return 1;
    }

    const uint8_t *bundle = __ehdr_start + g_lonely_anchor.bundle_vaddr;
    size_t bsize = (size_t)g_lonely_anchor.bundle_size;

    const lnyb_header_t *hdr = (const lnyb_header_t *)bundle;
    if (memcmp(hdr->magic, "LNYB0001", 8) != 0) {
        notify("Lonely Y2JB: Invalid bundle magic.");
        return 2;
    }

    if (hdr->payload_count > 16) {
        notify("Lonely Y2JB: Too many payloads in bundle.");
        return 3;
    }

    size_t table_end = sizeof(lnyb_header_t) + hdr->payload_count * sizeof(lnyb_payload_t);
    if (table_end > bsize) {
        notify("Lonely Y2JB: Truncated payload table.");
        return 4;
    }

    /* Verify autoload.txt bounds + CRC */
    if ((uint64_t)hdr->autoload_off + hdr->autoload_len > bsize) {
        notify("Lonely Y2JB: Truncated autoload.txt.");
        return 5;
    }
    if (crc32_update(0, bundle + hdr->autoload_off, hdr->autoload_len) != hdr->autoload_crc) {
        notify("Lonely Y2JB: autoload.txt CRC mismatch.");
        return 6;
    }

    /* Verify download0.dat.gz bounds + CRC if included */
    if (hdr->download0_len > 0) {
        if ((uint64_t)hdr->download0_off + hdr->download0_len > bsize) {
            notify("Lonely Y2JB: Truncated download0.dat.gz.");
            return 7;
        }
        if (crc32_update(0, bundle + hdr->download0_off, hdr->download0_len) != hdr->download0_crc) {
            notify("Lonely Y2JB: download0.dat.gz CRC mismatch.");
            return 8;
        }
    }

    /* Verify every payload bounds + CRC before touching disk */
    const lnyb_payload_t *entries = (const lnyb_payload_t *)(bundle + sizeof(lnyb_header_t));
    for (uint32_t i = 0; i < hdr->payload_count; i++) {
        if ((uint64_t)entries[i].offset + entries[i].length > bsize) {
            notify("Lonely Y2JB: Truncated payload in bundle.");
            return 9;
        }
        if (crc32_update(0, bundle + entries[i].offset, entries[i].length) != entries[i].crc32) {
            notify("Lonely Y2JB: Payload CRC mismatch.");
            return 10;
        }
    }

    /* Determine target YouTube Title ID(s) */
    const char *targets[3];
    int target_count = 0;
    int is_auto = (strcmp(hdr->target_region, "AUTO") == 0);

    if (is_auto) {
        for (int i = 0; i < 3; i++) {
            if (is_youtube_installed(ALL_TITLES[i]))
                targets[target_count++] = ALL_TITLES[i];
        }
    } else {
        if (is_youtube_installed(hdr->target_region))
            targets[target_count++] = hdr->target_region;
    }

    if (target_count == 0) {
        notify("Lonely Y2JB: YouTube (PPSA01650/51/52) not found!\nInstall YouTube PKG via nexHEN Debug Settings first.");
        return 11;
    }

    notify("Lonely Y2JB: Installing bundle... please wait.");

    /* Write download0.dat for each target YouTube app */
    if (hdr->download0_len > 0) {
        for (int t = 0; t < target_count; t++) {
            if (install_download0(targets[t], bundle + hdr->download0_off, hdr->download0_len) != 0) {
                char err[256];
                snprintf(err, sizeof(err), "Lonely Y2JB: Failed writing download0.dat for %s.", targets[t]);
                notify(err);
                return 12;
            }
        }
    }

    /* Write autoload.txt + payloads to /data/ps5_autoloader[_TITLE_ID]/ */
    char data_dir[256];
    if (is_auto)
        snprintf(data_dir, sizeof(data_dir), "/data/ps5_autoloader");
    else
        snprintf(data_dir, sizeof(data_dir), "/data/ps5_autoloader_%s", hdr->target_region);

    if (mkdir_p(data_dir) != 0) {
        notify("Lonely Y2JB: Failed creating /data/ps5_autoloader directory.");
        return 13;
    }

    for (uint32_t i = 0; i < hdr->payload_count; i++) {
        char ppath[384];
        snprintf(ppath, sizeof(ppath), "%s/%s", data_dir, entries[i].filename);
        int wrc = (strcmp(entries[i].filename, "nexHEN-PS5.elf") == 0)
            ? install_nexhen_payload(ppath, bundle + entries[i].offset, entries[i].length)
            : write_file_atomic(ppath, bundle + entries[i].offset, entries[i].length);
        if (wrc != 0) {
            notify("Lonely Y2JB: Failed writing payload ELF to /data.");
            return 14;
        }
    }

    char auto_path[384];
    snprintf(auto_path, sizeof(auto_path), "%s/autoload.txt", data_dir);
    if (write_file_atomic(auto_path, bundle + hdr->autoload_off, hdr->autoload_len) != 0) {
        notify("Lonely Y2JB: Failed writing autoload.txt.");
        return 15;
    }

    char done_msg[512];
    snprintf(done_msg, sizeof(done_msg),
             "Lonely Y2JB installed (%u payload%s -> %s)!\nReboot PS5 and open YouTube.",
             hdr->payload_count, hdr->payload_count == 1 ? "" : "s", data_dir);
    notify(done_msg);
    return 0;
}
