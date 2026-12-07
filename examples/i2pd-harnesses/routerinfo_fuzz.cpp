// libFuzzer harness for i2pd: RouterInfo parsing (RouterInfo blocks
// arrive in SSU2/NTCP2 sessions and DatabaseStore messages).
#include <cstddef>
#include <cstdint>
#include "RouterInfo.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > i2p::data::MAX_RI_BUFFER_SIZE) return 0;
    i2p::data::RouterInfo ri(data, size);
    (void)ri.IsUnreachable();
    return 0;
}
