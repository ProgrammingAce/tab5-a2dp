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
    // One round of the app every 50 ms, 40 slots each, with `missed` of them unanswered. Returns when the stream is given
    // up, or -1 if it still isn't after `ms`. An ACK comes at `ack_ms`.
    const auto give_up = [](int missed, int ack_ms, int ms, int* kept) {
        a2dp_native::AudioProgress a;
        uint32_t slots = 0xffff0000u, miss = 0xfffffff0u;
        for (int t = 0; t <= ms; t += 50, slots += 40, miss += static_cast<uint32_t>(missed)) {
            const int64_t now = 5000000 + int64_t(t) * 1000;
            if (!a.stalled(now, t >= ack_ms ? 8 : 7, true, slots, miss)) continue;
            if (!a.sit_out(now, slots, miss)) return t;
            ++*kept;
        }
        return -1;
    };
    int kept = 0;
    // Three of four replies missing for 30 minutes, and nothing gets through: that ends after 10 s.
    assert(give_up(30, 1 << 30, 30 * 60 * 1000, &kept) == 10000 && kept == 4);
    // The same with an ACK after 9 s: 10 s from there.
    assert(give_up(30, 9000, 30 * 60 * 1000, &(kept = 0)) == 19000 && kept == 8);
    // A dropout of 5 s that ends with an ACK is sat out, and nothing is given up in the 2 s after it.
    assert(give_up(40, 5000, 6900, &(kept = 0)) == -1 && kept == 2);
    // A headset that answers but takes no media isn't sat out at all, right after an ACK either.
    assert(give_up(0, 1 << 30, 60000, &(kept = 0)) == 2000 && kept == 0);
    assert(give_up(20, 1000, 60000, &(kept = 0)) == 3000 && kept == 0);
    // Counters that restart begin a new window, but don't extend the 10 s.
    {
        a2dp_native::AudioProgress a;
        int given_up = -1;
        for (int t = 0; t <= 60000 && given_up < 0; t += 50) {
            const uint32_t n = static_cast<uint32_t>(t % 3000) / 50 * 40;
            if (a.stalled(int64_t(t) * 1000, 7, true, n, n) && !a.sit_out(int64_t(t) * 1000, n, n)) given_up = t;
        }
        assert(given_up >= 10000 && given_up <= 12000);
    }
    std::puts("A2DP media progress: PASS");
}
