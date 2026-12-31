#include <assert.h>
#include <stdio.h>
#include "br_flow.h"

/* Media waits while the host has queued an L2CAP packet only in part. */
static void host_packets(void)
{
    static const uint8_t lmp[2] = {0x07, 0x13};
    static uint8_t pkt[4 + 700];
    br_flow_host_t h = {0, 0, false};
    int64_t t = 5000000000; /* later than 2^32 us */
    assert(!br_flow_host_busy(&h, t));
    for (unsigned frag = 17; frag <= 27; frag += 10) /* DM1, DH1 */
        for (unsigned len = 0; len <= 700; ++len) {
            const unsigned total = 4 + len;
            pkt[0] = (uint8_t)len; pkt[1] = (uint8_t)(len >> 8); pkt[2] = 0x40; pkt[3] = 0;
            for (unsigned off = 0; off < total; off += frag) {
                const unsigned n = total - off < frag ? total - off : frag;
                br_flow_host_queued(&h, off ? 1 : 2, pkt + off, n, t);
                assert(br_flow_host_busy(&h, t) == (off + n < total));
                br_flow_host_queued(&h, 3, lmp, 2, t + 60000); /* LMP between them changes nothing */
                assert(br_flow_host_busy(&h, t + 99999) == (off + n < total));
                assert(!br_flow_host_busy(&h, t + 100000));
                t += 99999;
            }
        }
    /* A fragment gets lost: media goes on after 100 ms, and the next packet of the host counts from its start. */
    pkt[0] = 100; pkt[1] = 0;
    br_flow_host_queued(&h, 2, pkt, 27, t);
    br_flow_host_queued(&h, 1, pkt + 54, 27, t + 1000);
    assert(br_flow_host_busy(&h, t + 100999) && !br_flow_host_busy(&h, t + 101000));
    pkt[0] = 3;
    br_flow_host_queued(&h, 2, pkt, 7, t + 2000);
    assert(!br_flow_host_busy(&h, t + 2000));
    /* A continuation without a start, more bytes than announced and a start without a length keep nobody waiting. */
    br_flow_host_queued(&h, 1, pkt, 27, t);
    assert(!br_flow_host_busy(&h, t));
    br_flow_host_queued(&h, 2, pkt, 27, t);
    assert(!br_flow_host_busy(&h, t));
    pkt[0] = 100;
    br_flow_host_queued(&h, 2, pkt, 1, t);
    assert(!br_flow_host_busy(&h, t));
}

/* The host is slow with the second half of a packet of 54 bytes. */
static void late_fragments(void)
{
    static uint8_t pkt[54] = {50, 0, 0x40, 0};
    br_flow_host_t h = {0, 0, false};
    const int64_t t = 5000000000;
    /* It finds no room for it and tries again every 5 ms, for a second: media waits all that time. */
    br_flow_host_queued(&h, 2, pkt, 27, t);
    for (int i = 1; i <= 200; ++i) {
        assert(br_flow_host_busy(&h, t + i * 5000));
        assert(!br_flow_host_late(&h, 1));
        br_flow_host_full(&h, 1, t + i * 5000);
    }
    assert(br_flow_host_busy(&h, t + 1099999) && !br_flow_host_busy(&h, t + 1100000)); /* it has stopped trying */
    /* The command comes after 101 ms, and media went first: the rest is discarded, however much of it comes. */
    br_flow_host_queued(&h, 2, pkt, 27, t);
    assert(!br_flow_host_busy(&h, t + 101000) && !br_flow_host_late(&h, 1));
    br_flow_host_give_up(&h);
    assert(br_flow_host_late(&h, 1) && br_flow_host_late(&h, 1));
    br_flow_host_full(&h, 1, t + 102000);
    assert(!br_flow_host_busy(&h, t + 102000)); /* and media doesn't wait for it */
    /* LMP and the start of the next packet are never late, and that packet counts from its start. */
    assert(!br_flow_host_late(&h, 3) && !br_flow_host_late(&h, 2));
    br_flow_host_queued(&h, 3, pkt, 2, t + 103000);
    assert(br_flow_host_late(&h, 1));
    br_flow_host_queued(&h, 2, pkt, 27, t + 104000);
    assert(br_flow_host_busy(&h, t + 104000) && !br_flow_host_late(&h, 1));
    br_flow_host_queued(&h, 1, pkt + 27, 27, t + 105000);
    assert(!br_flow_host_busy(&h, t + 105000));
    /* Media after a whole packet cuts nothing, and without media a late fragment still counts. */
    br_flow_host_give_up(&h);
    assert(!br_flow_host_late(&h, 1));
    br_flow_host_queued(&h, 2, pkt, 27, t + 200000);
    assert(!br_flow_host_busy(&h, t + 700000) && !br_flow_host_late(&h, 1));
    br_flow_host_queued(&h, 1, pkt + 27, 27, t + 700000);
    assert(!h.left && !h.cut);
}

int main(void)
{
    br_flow_t s;
    br_flow_reset(&s);
    assert(br_flow_allow(&s, true, 1));
    assert(br_flow_allow(&s, true, 2));
    assert(br_flow_seqn(&s, true, 1) == 1);
    /* An ACK advances the next data SEQN to zero, but a POLL must retain one. */
    assert(br_flow_seqn(&s, false, 0) == 1);
    br_flow_payload(&s, 1, 0);
    assert(!br_flow_allow(&s, true, 1));
    assert(!br_flow_allow(&s, true, 2));
    assert(br_flow_allow(&s, true, 3));
    /* An unrelated LMP packet does not clear payload STOP. */
    br_flow_payload(&s, 3, 1);
    assert(!br_flow_allow(&s, true, 2));
    assert(br_flow_seqn(&s, false, 0) == 1);
    br_flow_payload(&s, 1, 1);
    assert(br_flow_allow(&s, true, 2));
    /* Header STOP blocks every ACL packet while retaining the pending SEQN. */
    for (uint8_t llid = 1; llid <= 3; ++llid) assert(!br_flow_allow(&s, false, llid));
    assert(br_flow_seqn(&s, false, 0) == 1);
    assert(br_flow_allow(&s, true, 2));
    assert(br_flow_seqn(&s, true, 0) == 0);
    assert(br_flow_seqn(&s, false, 1) == 0);
    br_flow_payload(&s, 2, 0);
    br_flow_reset(&s);
    assert(br_flow_allow(&s, true, 2));
    assert(br_flow_seqn(&s, false, 1) == 0);
    host_packets();
    late_fragments();
    puts("BR flow control: PASS");
    return 0;
}
