// libFuzzer harness for i2pd: LeaseSet2 parsing.
// NetDb's HandleDatabaseStoreMessage passes the store payload of a
// DatabaseStore message to this constructor. First byte: store type.
#include <cstddef>
#include <cstdint>
#include "LeaseSet.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    i2p::data::LeaseSet2 ls(data[0], data + 1, size - 1, false);
    (void)ls.IsValid();
    return 0;
}
