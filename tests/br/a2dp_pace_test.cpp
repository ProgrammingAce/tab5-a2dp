#include "bt/a2dp_pace.h"
#include <cassert>
#include <cmath>
#include <cstdio>

using namespace a2dp_native;

constexpr int64_t kHour = 3600 * 1000000LL;
constexpr uint32_t kRates[] = {44100, 48000, 32000, 16000};
constexpr int kPpm[] = {0, 1, -1, 20, -20, 100, -100, 3333, -100000, 100000};

// The encoder's formula before: one product, which leaves 64 bits after 6 to 8 hours.
int64_t one_product(int64_t us, uint32_t freq, int spf, int ppm) {
    return us * freq / spf * (1000000 + ppm) / 1000000 / 1000000 + 14;
}

int main() {
    // For the first six hours exactly the same frames as before, whatever the sink negotiated (16 to 128 samples).
    for (uint32_t freq : kRates)
        for (int spf = 128; spf >= 16; spf /= 2)
            for (int ppm : kPpm)
                for (int64_t t = 0; t < 6 * kHour * spf / 128; t += 1 + t / 50) assert(frames_due(t, freq, spf, ppm) == one_product(t, freq, spf, ppm));

    // Then 48 hours at the right rate: never back, and never more than a batch of the encoder (4 frames) in its 4 ms.
    for (uint32_t freq : kRates)
        for (int ppm : kPpm)
            for (int64_t from = 0; from < 48 * kHour; from += kHour / 5) {
                int64_t last = frames_due(from, freq, 128, ppm);
                for (int64_t t = from + 4000; t < from + 2000000; t += 4000) {
                    const int64_t due = frames_due(t, freq, 128, ppm);
                    assert(due >= last && due <= last + 4);
                    assert(std::fabs(due - 13.5 - t * 1e-6 * freq / 128 * (1 + ppm * 1e-6)) < 0.51);
                    last = due;
                }
            }
    assert(frames_due(48 * kHour, 44100, 128, 0) == 48LL * 3600 * 44100 / 128 + 14);
    assert(frames_due(48 * kHour, 48000, 128, 0) == 48LL * 3600 * 48000 / 128 + 14);
    std::puts("A2DP pacing: PASS");
}
