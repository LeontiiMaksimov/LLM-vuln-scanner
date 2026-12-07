#include <string.h>

#include "vp.h"

uint16_t vp_read_u16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

uint32_t vp_read_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Simple rolling checksum over n bytes. */
uint32_t vp_checksum(const uint8_t *p, size_t n)
{
    uint32_t sum = 0x811c9dc5u;
    size_t i;

    for (i = 0; i < n; i++)
        sum = (sum ^ p[i]) * 16777619u;
    return sum;
}

/*
 * Copy a NUL-terminated string into a buffer of `cap` bytes.
 * Returns 0 on success, -1 if it does not fit.
 */
int vp_copy_bounded(char *dst, size_t cap, const char *src)
{
    if (strlen(src) >= cap)
        return -1;
    strcpy(dst, src);
    return 0;
}
