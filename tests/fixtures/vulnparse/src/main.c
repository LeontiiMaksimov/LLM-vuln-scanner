/* vpdump: parse a message file and print a summary. */
#include <stdio.h>
#include <stdlib.h>

#include "vp.h"

int main(int argc, char **argv)
{
    static uint8_t buf[65536];
    char path[256];
    struct vp_msg msg;
    size_t n;
    FILE *f;

    if (argc != 2 || vp_copy_bounded(path, sizeof(path), argv[1]) != 0) {
        fprintf(stderr, "usage: vpdump FILE\n");
        return 2;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        perror(path);
        return 1;
    }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    if (vp_parse_message(buf, n, &msg) != 0) {
        fprintf(stderr, "%s: malformed message\n", path);
        vp_msg_free(&msg);
        return 1;
    }
    printf("records=%u name=%s label=%s tag=%08x blob=%08x count=%u\n",
           msg.records, msg.name ? msg.name : "-", msg.label,
           (unsigned)msg.tag_sum, (unsigned)msg.blob_sum, (unsigned)msg.count);
    vp_msg_free(&msg);
    return 0;
}
