#pragma once
#include <stdbool.h>
#include <stdint.h>

/* Core v5.4 Vol 2 Part B 4.5.3, 6.6.2 and 7.6.2.6.
 * Payload STOP persists until a CRC-verified ACL-U GO. Header STOP applies to
 * the next transmission only (a missing/invalid header implies GO). POLL/NULL
 * must retain the SEQN of the last transmitted CRC packet, even after its ACK. */
typedef struct {
    uint8_t payload_go;
    uint8_t last_seqn;
} br_flow_t;

#define BR_FLOW_INLINE static inline __attribute__((always_inline))
BR_FLOW_INLINE void br_flow_reset(volatile br_flow_t *s)
{
    s->payload_go = 1;
    s->last_seqn = 0;
}
/* Call only after successful CRC verification, including empty ACL-U packets. */
BR_FLOW_INLINE void br_flow_payload(volatile br_flow_t *s, uint8_t llid, uint8_t go)
{
    if (llid == 1 || llid == 2) s->payload_go = !!go;
}
BR_FLOW_INLINE bool br_flow_allow(const volatile br_flow_t *s, bool header_go, uint8_t llid)
{
    return header_go && (llid == 3 || ((llid == 1 || llid == 2) && s->payload_go));
}
BR_FLOW_INLINE uint8_t br_flow_seqn(volatile br_flow_t *s, bool data, uint8_t seqn)
{
    if (data) s->last_seqn = seqn & 1u;
    return s->last_seqn;
}

/* The host queues a longer L2CAP packet with one command per fragment. Media must not get in between: the peer drops
 * an unfinished packet when the next start fragment (LLID 2) arrives (6.6.2). So media waits until the last fragment
 * is queued, but never longer than 100 ms after the previous one, because a command can get lost. */
#define BR_FLOW_HOST_WAIT_US 100000
typedef struct {
    uint32_t left; /* bytes of the packet that are not queued yet */
    int64_t at;    /* when its last fragment was queued, us */
} br_flow_host_t;
/* Call for every fragment of the host that went into the queue. */
BR_FLOW_INLINE void br_flow_host_queued(br_flow_host_t *h, uint8_t llid, const uint8_t *data, unsigned len, int64_t now)
{
    if (llid == 3) return; /* LMP may go between L2CAP fragments */
    if (llid == 2) h->left = len < 2 ? 0 : 4u + data[0] + 256u * data[1]; /* L2CAP header: length, CID */
    h->left -= len < h->left ? len : h->left;
    h->at = now;
}
BR_FLOW_INLINE bool br_flow_host_busy(const br_flow_host_t *h, int64_t now)
{
    return h->left && now - h->at < BR_FLOW_HOST_WAIT_US;
}
#undef BR_FLOW_INLINE
