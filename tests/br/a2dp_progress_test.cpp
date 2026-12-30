#include "bt/a2dp_progress.h"
#include <cassert>
#include <cstdio>

int main() {
    a2dp_native::AudioProgress p;
    // A queued packet must fail to advance for a complete two seconds.
    assert(!p.stalled(0, 10, true));
    assert(!p.stalled(1999999, 10, true));
    assert(p.stalled(2000000, 10, true));
    // Any ACK progress, including wraparound, starts a fresh window.
    assert(!p.stalled(9000000, 11, true));
    assert(!p.stalled(10000000, 11, true));
    assert(!p.stalled(17000000, 0xffffffffu, true));
    assert(!p.stalled(18000000, 0, true));
    // A high-loss link that keeps delivering packets must never trip.
    for (unsigned i = 1; i <= 100; ++i)
        assert(!p.stalled(18000000 + int64_t(i) * 1500000, i, true));
    // Empty audio queues and suspended streams are not media failures.
    assert(!p.stalled(200000000, 100, false));
    assert(!p.stalled(900000000, 100, false));
    assert(!p.stalled(1000000000, 100, true));
    assert(!p.stalled(1001999999, 100, true));
    p.reset(); // invalid telemetry, a new connection, or suspend
    assert(!p.stalled(2000000000, 100, true));
    assert(!p.stalled(2001999999, 100, true));
    assert(p.stalled(2002000000, 100, true));
    // A fresh time origin does not inherit the previous deadline.
    assert(!p.stalled(0, 100, true));

    // Why it stalled: 1600 slots go by in two seconds.
    const struct { uint32_t slots, missed; bool dropout; } why[] = {
        {1600, 1600, true},   // out of range
        {1600, 1584, true},   // 90 % of the packets lost each way
        {1600, 801, true},
        {1600, 800, false},
        {1600, 656, false},   // 41 % missing: such links carry media, so the headset refuses it
        {1600, 0, false},     // answers every slot, takes no media
        {0, 0, false},        // no counters: a stall as before
    };
    for (const auto& w : why) {
        a2dp_native::AudioProgress f;
        // Replies missed before the last ACK do not count, and the counters may wrap.
        const uint32_t slots = 0xffffff00u, missed = 0xfffffff0u;
        assert(!f.stalled(0, 1, true, slots - 5000, missed - 5000));
        assert(!f.stalled(1000000, 2, true, slots, missed));
        assert(f.stalled(3000000, 2, true, slots + w.slots, missed + w.missed));
        assert(f.dropout(slots + w.slots, missed + w.missed) == w.dropout);
    }
    // A headset that refuses media right after a dropout is found by the next two seconds.
    a2dp_native::AudioProgress r;
    assert(!r.stalled(0, 7, true, 1000, 0));
    assert(r.stalled(2000000, 7, true, 2600, 1600) && r.dropout(2600, 1600));
    r.reset();
    assert(!r.stalled(2050000, 7, true, 2640, 1640));
    assert(!r.stalled(4000000, 7, true, 4200, 1640));
    assert(r.stalled(4050000, 7, true, 4240, 1640) && !r.dropout(4240, 1640));
    // The round that resumes the media still passes the counters from before the FIFO reset. After it, a headset that
    // answers (0) isn't a dropout, and one that is gone (1) is.
    for (int gone = 0; gone < 2; ++gone) {
        a2dp_native::AudioProgress n;
        assert(!n.stalled(0, 0, true, 100000, 5000));
        assert(!n.stalled(50000, 0, true, 100040, gone ? 40 : 1));
        assert(!n.stalled(2000000, 0, true, 101600, gone ? 1600 : 30));
        assert(n.stalled(2050000, 0, true, 101640, gone ? 1640 : 31));
        assert(n.dropout(101640, gone ? 1640 : 31) == (gone == 1));
    }
    std::puts("A2DP media progress: PASS");
}
