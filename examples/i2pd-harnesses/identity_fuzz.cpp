// libFuzzer harness for i2pd: IdentityEx::FromBuffer (router and
// destination identities inside RouterInfos, LeaseSets, I2CP, SAM).
#include <cstddef>
#include <cstdint>
#include "Identity.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    i2p::data::IdentityEx id;
    (void)id.FromBuffer(data, size);
    return 0;
}
