/* libFuzzer entry point for the whole-message parser. */
#include <stddef.h>
#include <stdint.h>

#include "vp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct vp_msg msg;

    vp_parse_message(data, size, &msg);
    vp_msg_free(&msg);
    return 0;
}
