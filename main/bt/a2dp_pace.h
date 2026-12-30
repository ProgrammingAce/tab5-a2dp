#pragma once

#include <cstdint>

namespace a2dp_native {

// SBC frames that the C6 should have after elapsed_us of a stream: real time, corrected by ppm, plus a lead of 14 frames
// (about 40 ms). In one product, frames * 1000000 * 1000000 leaves 64 bits after 7 h 26 min at 44.1 kHz (6 h 50 min at
// 48 kHz) and the sound stops, so whole frames and the rest are corrected apart.
inline int64_t frames_due(int64_t elapsed_us, uint32_t freq, int spf, int ppm) {
    const int64_t rate = 1000000 + ppm;
    const int64_t u = elapsed_us * freq / spf;  // millionths of a frame
    return (u / 1000000 * rate + u % 1000000 * rate / 1000000) / 1000000 + 14;
}

}  // namespace a2dp_native
