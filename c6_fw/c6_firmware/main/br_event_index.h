#pragma once
#include <stdint.h>

/* Index of a 625 us event from its start time: *ref_k + round((start - *ref) / 625). The controller's microsecond
 * clock has 32 bits and wraps every 71.6 minutes, and connections last longer. So the reference moves along with the
 * events, always by whole events. The difference is signed: a start before the reference gives a smaller index, the
 * same as with a fixed reference. */
static inline __attribute__((always_inline)) uint32_t br_event_index(uint32_t *ref, uint32_t *ref_k, uint32_t start)
{
    const int32_t d = (int32_t)(start - *ref + 312u);
    const int32_t n = d / 625 - (d % 625 < 0);
    *ref += (uint32_t)n * 625u;
    *ref_k += (uint32_t)n;
    return *ref_k;
}
