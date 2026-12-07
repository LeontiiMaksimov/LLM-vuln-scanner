#include <stdlib.h>
#include <string.h>

#include "vp.h"

/* NAME record: a display name, stored in a heap buffer. */
int vp_parse_name(const uint8_t *val, size_t len, struct vp_msg *msg)
{
    char *name = malloc(VP_NAME_MAX);

    if (name == NULL)
        return -1;
    memcpy(name, val, len);
    name[VP_NAME_MAX - 1] = '\0';

    free(msg->name);
    msg->name = name;
    return 0;
}

/* LABEL record: a short label, stored inline. */
int vp_parse_label(const uint8_t *val, size_t len, struct vp_msg *msg)
{
    if (len >= VP_LABEL_MAX)
        return -1;
    memcpy(msg->label, val, len);
    msg->label[len] = '\0';
    return 0;
}

/* TAG record: up to VP_TAG_MAX bytes; only its checksum is kept. */
int vp_parse_tag(const uint8_t *val, size_t len, struct vp_msg *msg)
{
    char tag[VP_TAG_MAX];

    if (len > sizeof(tag))
        return -1;
    memcpy(tag, val, len);
    tag[len] = '\0';

    msg->tag_sum = vp_checksum((const uint8_t *)tag, len);
    return 0;
}

/* BLOB record: a 4-byte header followed by the payload to checksum. */
int vp_parse_blob(const uint8_t *val, size_t len, struct vp_msg *msg)
{
    size_t payload = len - VP_BLOB_HEADER;

    msg->blob_sum = vp_checksum(val + VP_BLOB_HEADER, payload);
    return 0;
}

/* COUNT record: exactly one big-endian 32-bit integer. */
int vp_parse_count(const uint8_t *val, size_t len, struct vp_msg *msg)
{
    if (len != 4)
        return -1;
    msg->count = vp_read_u32(val);
    return 0;
}

int vp_parse_message(const uint8_t *data, size_t len, struct vp_msg *out)
{
    size_t off = 4;
    unsigned i, nrec;

    memset(out, 0, sizeof(*out));
    if (len < 4)
        return -1;
    if (data[0] != VP_MAGIC0 || data[1] != VP_MAGIC1 || data[2] != VP_VERSION)
        return -1;
    nrec = data[3];
    if (nrec > VP_MAX_RECORDS)
        return -1;

    for (i = 0; i < nrec; i++) {
        const uint8_t *val;
        size_t rlen;
        uint8_t type;
        int rc;

        if (len - off < 3)
            return -1;
        type = data[off];
        rlen = vp_read_u16(data + off + 1);
        off += 3;
        if (rlen > len - off)
            return -1;
        val = data + off;

        switch (type) {
        case VP_T_NAME:  rc = vp_parse_name(val, rlen, out);  break;
        case VP_T_LABEL: rc = vp_parse_label(val, rlen, out); break;
        case VP_T_TAG:   rc = vp_parse_tag(val, rlen, out);   break;
        case VP_T_BLOB:  rc = vp_parse_blob(val, rlen, out);  break;
        case VP_T_COUNT: rc = vp_parse_count(val, rlen, out); break;
        default:         rc = 0;                              break;
        }
        if (rc != 0)
            return rc;
        off += rlen;
        out->records++;
    }
    return 0;
}

void vp_msg_free(struct vp_msg *msg)
{
    free(msg->name);
    msg->name = NULL;
}
