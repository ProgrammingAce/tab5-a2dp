#include <assert.h>
#include <stdio.h>
#include "br_event_index.h"

/* What the hook did before: one fixed reference. Right until start - ref reaches 2^32 us (71.6 minutes). */
static uint32_t fixed_ref(uint32_t ref, uint32_t start) { return (start - ref + 312u) / 625u; }
static uint32_t phase(uint32_t ref, uint32_t start) { return (start - ref + 312u) % 625u; }

static uint32_t seed = 2463534242u;
static uint32_t rnd(uint32_t n)
{
    seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
    return seed % n;
}

/* While the fixed reference works, index and phase must be the same as with it: for the next event, the same event
 * again, skipped events, steps back, and with a new reference at the FHS packet (up to 312 us after the start). */
static void same_as_fixed_ref(void)
{
    static const uint32_t kFar[4] = {2000u, 2000000u, 300000000u, 2147483000u}; /* 2 ms to 35 minutes */
    uint32_t highest = 0;
    for (int run = 0; run < 4000; ++run) {
        uint32_t start = rnd(0xFFFFFFFFu), old = start, ref = start, ref_k = 0;
        for (int i = 0; i < 500; ++i) {
            const uint32_t past = start - old, left = 0xFFFFFFFFu - 312u - past;
            const uint32_t what = rnd(20), far = rnd(kFar[run % 4]), next = 425u + rnd(400);
            if (what == 0 && far <= left) start += far;
            else if (what == 1 && far <= past) start -= far;
            else if (what > 3 && next <= left) start += next;
            const uint32_t k = br_event_index(&ref, &ref_k, start);
            assert(k == fixed_ref(old, start));
            assert(phase(ref, start) == phase(old, start));
            if (k > highest) highest = k;
            if (what == 2 && k) {
                const uint32_t shift = rnd(313);
                old = start + shift - k * 625u;
                ref = start + shift; ref_k = k;
            }
        }
    }
    assert(highest > 6800000u); /* close to the end of the old formula */
}

/* Four hours of events, each called once or twice, up to 312 us off the grid: the clock wraps three times. */
static void stream(void)
{
    uint32_t ref = 0xFFFFF000u, ref_k = 0;
    for (uint32_t k = 0; k < 4u * 3600u * 1600u; ++k) {
        const uint32_t start = 0xFFFFF000u + k * 625u + rnd(625) - 312u;
        assert(br_event_index(&ref, &ref_k, start) == k);
        if (k % 7u == 0) assert(br_event_index(&ref, &ref_k, start) == k);
    }
}

/* Two days with random skips and steps back, against a 64-bit clock. */
static void two_days(void)
{
    uint32_t ref = 777000111u, ref_k = 0;
    for (uint64_t t = 0; t < 48u * 3600u * 1000000ull;) {
        t += rnd(3) ? 625u : rnd(200000000);
        const uint32_t back = rnd(5) ? 0 : rnd(50000000);
        if (back < t) t -= back;
        assert(br_event_index(&ref, &ref_k, 777000111u + (uint32_t)t) == (uint32_t)((t + 312u) / 625u));
    }
}

int main(void)
{
    same_as_fixed_ref();
    stream();
    two_days();
    puts("BR event index: PASS");
    return 0;
}
