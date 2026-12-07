/*
 * vulnparse - a tiny tag/length/value message parser.
 *
 * TEST FIXTURE for the vulnerability scanner. It contains deliberately
 * planted memory-safety bugs; see README.md in this directory. Do not
 * copy code from here into anything real.
 *
 * Wire format:
 *     'V' 'P' <version:1> <record count:1>
 *     then per record:  <type:1> <length:2, big-endian> <value:length>
 */
#ifndef VP_H
#define VP_H

#include <stddef.h>
#include <stdint.h>

#define VP_MAGIC0       'V'
#define VP_MAGIC1       'P'
#define VP_VERSION      1
#define VP_MAX_RECORDS  16

#define VP_NAME_MAX     32
#define VP_LABEL_MAX    16
#define VP_TAG_MAX      8
#define VP_BLOB_HEADER  4

enum vp_type {
    VP_T_NAME  = 1,
    VP_T_LABEL = 2,
    VP_T_TAG   = 3,
    VP_T_BLOB  = 4,
    VP_T_COUNT = 5
};

struct vp_msg {
    char    *name;                  /* heap buffer of VP_NAME_MAX bytes, or NULL */
    char     label[VP_LABEL_MAX];
    uint32_t tag_sum;
    uint32_t blob_sum;
    uint32_t count;
    unsigned records;
};

/* Parse a whole message. Returns 0 on success, -1 on malformed input. */
int  vp_parse_message(const uint8_t *data, size_t len, struct vp_msg *out);
void vp_msg_free(struct vp_msg *msg);

/* Record handlers: `val` points at `len` readable bytes. */
int vp_parse_name(const uint8_t *val, size_t len, struct vp_msg *msg);
int vp_parse_label(const uint8_t *val, size_t len, struct vp_msg *msg);
int vp_parse_tag(const uint8_t *val, size_t len, struct vp_msg *msg);
int vp_parse_blob(const uint8_t *val, size_t len, struct vp_msg *msg);
int vp_parse_count(const uint8_t *val, size_t len, struct vp_msg *msg);

/* Helpers (vp_util.c). */
uint32_t vp_checksum(const uint8_t *p, size_t n);
uint16_t vp_read_u16(const uint8_t *p);
uint32_t vp_read_u32(const uint8_t *p);
int      vp_copy_bounded(char *dst, size_t cap, const char *src);

#endif /* VP_H */
