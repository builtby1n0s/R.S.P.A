#ifndef RSPA_RECORD_HPP
#define RSPA_RECORD_HPP
#include "rspa.h"
#include <array>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace rspa {
using bytes = std::span<const uint8_t>;
using master_key = std::array<uint8_t, RSPA_V1_KEY_BYTES>;
struct error : std::runtime_error {
    rspa_v1_status status;
    explicit error(rspa_v1_status code)
        : std::runtime_error("R.S.P.A status " + std::to_string(code)), status(code) {}
};
inline void check(rspa_v1_status code) {
    if (code != RSPA_V1_OK) throw error(code);
}
inline void initialize() {
    if (rspa_v1_abi_version() != RSPA_V1_ABI_VERSION)
        throw std::runtime_error("incompatible R.S.P.A ABI");
    check(rspa_v1_initialize());
}

// Move-only RAII. Serialize seal calls on the same sealer.
class sealer {
    std::unique_ptr<rspa_v1_sealer, decltype(&rspa_v1_sealer_free)> handle{nullptr, rspa_v1_sealer_free};
public:
    explicit sealer(master_key &fresh_key) {
        initialize();
        rspa_v1_sealer *raw{};
        check(rspa_v1_sealer_generate(&raw, fresh_key.data(), fresh_key.size()));
        handle.reset(raw);
    }
    std::vector<uint8_t> seal(bytes aad, bytes clear) {
        if (clear.size() > RSPA_V1_MAX_PLAINTEXT) throw error(RSPA_V1_ARGUMENT);
        std::vector<uint8_t> wire(clear.size() + RSPA_V1_OVERHEAD);
        size_t written{};
        check(rspa_v1_seal(handle.get(), aad.data(), aad.size(), clear.data(), clear.size(),
                           wire.data(), wire.size(), &written));
        return wire;
    }
};
class opener {
    std::unique_ptr<rspa_v1_opener, decltype(&rspa_v1_opener_free)> handle{nullptr, rspa_v1_opener_free};
public:
    explicit opener(const master_key &key) {
        initialize();
        rspa_v1_opener *raw{};
        check(rspa_v1_opener_import(&raw, key.data(), key.size()));
        handle.reset(raw);
    }
    std::vector<uint8_t> open(bytes aad, bytes wire) const {
        if (wire.size() < RSPA_V1_OVERHEAD || wire.size() > RSPA_V1_MAX_RECORD)
            throw error(RSPA_V1_INVALID_RECORD);
        std::vector<uint8_t> clear(wire.size() - RSPA_V1_OVERHEAD);
        size_t written{};
        check(rspa_v1_open(handle.get(), aad.data(), aad.size(), wire.data(), wire.size(),
                           clear.data(), clear.size(), &written));
        return clear;
    }
};
}
#endif
