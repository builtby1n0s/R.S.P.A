#include "rspa.hpp"
#include <cassert>
int main() {
    rspa::master_key key{};
    rspa::sealer sender(key);
    rspa::opener receiver(key);
    key.fill(0);
    const std::vector<uint8_t> aad{1, 0, 2};
    for (const auto size : {0u, 3u, 65536u}) {
        const std::vector<uint8_t> clear(size, 7);
        auto wire = sender.seal(aad, clear);
        assert(wire.size() == 73 + size && wire.front() == 3);
        assert(receiver.open(aad, wire) == clear);
        wire.back() ^= 1;
        try { receiver.open(aad, wire); return 1; }
        catch (const rspa::error &e) { assert(e.status == RSPA_V1_INVALID_RECORD); }
    }
}
