/* br_a2dp_src against a simulated A2DP sink (LMP responder side of SSP, authentication both ways, encryption,
 * L2CAP, AVDTP as initiator or passive). Checks sequencing and that both sides derive the same keys. */
#include <stdio.h>
#include <string.h>

#include "br/br_a2dp_src.h"
#include "br/br_e0.h"
#include "br/br_p192.h"
#include "br/br_safer.h"
#include "br/br_ssp.h"
#include "test.h"

/* ---- harness ---------------------------------------------------------------------------------------------------- */
typedef struct { uint8_t llid, len; uint8_t d[700]; uint16_t n; } msg_t;
#define QN 256
typedef struct {
    msg_t m[QN];
    int head, tail;
    int limit;      /* goes silent after that many (0 = never) */
    int slow, hold; /* slow: holds the rest back after each message, until the test clears hold */
} queue_t;
static void q_push(queue_t* q, uint8_t llid, const uint8_t* d, size_t n)
{
    if (q->limit && q->tail >= q->limit) return;
    msg_t* m = &q->m[q->tail++ % QN];
    m->llid = llid; m->n = (uint16_t)n; memcpy(m->d, d, n);
}
static int q_pop(queue_t* q, msg_t* out)
{
    if (q->head == q->tail || q->hold) return 0;
    *out = q->m[q->head++ % QN];
    q->hold = q->slow;
    return 1;
}

static int g_silent_after; /* option for scenario(): the sink goes silent after this many messages (0 = never) */
static int g_aborts, g_slow; /* options for the next scenario(): sink_t.aborts, queue_t.slow */
static uint32_t rng = 1;
static void rnd(uint8_t* o, size_t n) { for (size_t i = 0; i < n; ++i) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; o[i] = (uint8_t)rng; } }

typedef struct {
    queue_t to_sink, to_src;
    uint32_t t;
    int enc_mode, enc_rx_before_start;
    int enc_from; /* the sink's messages from this one on are encrypted (0 = none) */
    uint8_t kc[16];
    int ev_paired, ev_encrypted, ev_streaming, ev_failed, ev_name, ev_suspended, ev_remote;
    br_a2dp_remote_t remote;
    char name[64];
    uint8_t link_key[16];
    br_a2dp_stream_t stream;
    char fail_reason[80];
} world_t;

static void io_send(void* c, uint8_t llid, const uint8_t* d, size_t n) { q_push(&((world_t*)c)->to_sink, llid, d, n); }
static void io_set_enc(void* c, int mode, const uint8_t kc[16], const uint8_t addr[6])
{
    (void)addr;
    world_t* w = c;
    w->enc_mode = mode;
    memcpy(w->kc, kc, 16);
}
static void io_rand(void* c, uint8_t* o, size_t n) { (void)c; rnd(o, n); }
static uint32_t io_now(void* c) { return ((world_t*)c)->t; }
static void io_event(void* c, int ev, const void* arg)
{
    world_t* w = c;
    if (ev == BR_A2DP_EV_PAIRED) { ++w->ev_paired; memcpy(w->link_key, arg, 16); }
    if (ev == BR_A2DP_EV_ENCRYPTED) ++w->ev_encrypted;
    if (ev == BR_A2DP_EV_SUSPENDED) ++w->ev_suspended;
    if (ev == BR_A2DP_EV_REMOTE) { ++w->ev_remote; w->remote = *(const br_a2dp_remote_t*)arg; }
    if (ev == BR_A2DP_EV_NAME) { ++w->ev_name; snprintf(w->name, sizeof w->name, "%s", (const char*)arg); }
    if (ev == BR_A2DP_EV_STREAMING) { ++w->ev_streaming; w->stream = *(const br_a2dp_stream_t*)arg; }
    if (ev == BR_A2DP_EV_FAILED) { ++w->ev_failed; snprintf(w->fail_reason, sizeof w->fail_reason, "%s", (const char*)arg); }
}

/* ---- simulated sink --------------------------------------------------------------------------------------------- */
static const uint8_t A[6] = {0x1B, 0xCA, 0x22, 0x00, 0x00, 0x00}; /* central (us), LSB first */
static const uint8_t B[6] = {0xE0, 0xCD, 0x16, 0xBC, 0x58, 0xE4}; /* sink */

typedef struct {
    world_t* w;
    int allow_pairing, role_switch;
    int sink_int;      /* opens AVDTP itself: once the link is encrypted (1), or also right after the setup (2) */
    int wrong_key;     /* has another key (1), or none and leaves the source's au_rand unanswered (2) */
    int aac_first;     /* SEID 1 is an AAC endpoint (the source must move on to SEID 2) */
    int aborts;        /* configures the source, then aborts, and doesn't answer the source's own commands */
    int key_counter;   /* answers key size 16 with its own proposal */
    int suspend_once;  /* suspends the stream once it started; then expects the source's START */
    int ssp_skip;      /* pairing out of order: leaves out its public key (1), the confirm (2) or the number (3), sends its
                        * key again after the confirm (4), or the last part of its key twice (5) */
    int ssp_refused;   /* the source's refusal: opcode << 8 | error code */
    int key_size, caps_asked[3], suspended, starts, get_config_ok, suspends, avrcp_changed;
    int sdp_check;     /* looks up the source's SDP record first (24-byte chunks: continuation) */
    uint16_t sdp_src_cid;
    int sdp_in, sdp_out, sdp_sent, sdp_done, sdp_chunks;
    uint8_t sdp_buf[256];
    int sdp_len;
    int blocked;       /* connection requests the source refused for security */
    uint8_t key[16];
    int have_key;
    int enc;           /* what is unencrypted when encryption starts: all it sends from then on (1), only its accept
                        * (2), its refusal (3), or two requests just before its accept (4) */
    int early_answers; /* answers to those two */
    /* SSP */
    uint8_t d[24], x[24], y[24], peer[48], dh[24], na[16], nb[16], iocap_a[3];
    int peer_len, chunk;
    /* auth */
    uint8_t rand_b[16], aco[12];
    int auth_central_sent;
    int host_conn_accepted, setup_before_accept, setup_seen;
    /* L2CAP / AVDTP */
    uint16_t sig_src_cid, media_src_cid; /* the source's CIDs */
    int sig_up_in, sig_up_out, media_up_in, media_up_out, av_step, started;
    uint8_t ident;
    uint8_t rx[1024];
    int rx_len;
} sink_t;

static void s_lmp(sink_t* s, uint8_t op, uint8_t tid, const uint8_t* p, size_t n)
{
    uint8_t b[17];
    b[0] = (uint8_t)(op << 1 | tid);
    memcpy(b + 1, p, n);
    q_push(&s->w->to_src, 3, b, 1 + n);
}
static void s_ext(sink_t* s, uint8_t ext, uint8_t tid, const uint8_t* p, size_t n)
{
    uint8_t b[17];
    b[0] = (uint8_t)(127 << 1 | tid);
    b[1] = ext;
    memcpy(b + 2, p, n);
    q_push(&s->w->to_src, 3, b, 2 + n);
}
static void s_acc(sink_t* s, uint8_t tid, uint8_t op) { s_lmp(s, 3, tid, &op, 1); }
/* L2CAP frame to the source, fragmented to 27-byte DH1 payloads */
static void s_l2(sink_t* s, uint16_t cid, const uint8_t* p, size_t n)
{
    uint8_t f[700];
    f[0] = (uint8_t)n; f[1] = (uint8_t)(n >> 8); f[2] = (uint8_t)cid; f[3] = (uint8_t)(cid >> 8);
    memcpy(f + 4, p, n);
    for (size_t off = 0; off < n + 4; off += 27) q_push(&s->w->to_src, off ? 1 : 2, f + off, (n + 4 - off) < 27 ? n + 4 - off : 27);
}
static void s_sig(sink_t* s, uint8_t code, uint8_t ident, const uint8_t* d, size_t n)
{
    uint8_t c[64];
    c[0] = code; c[1] = ident; c[2] = (uint8_t)n; c[3] = 0;
    memcpy(c + 4, d, n);
    s_l2(s, 1, c, 4 + n);
}
static void s_av(sink_t* s, uint8_t label, uint8_t msg, uint8_t signal, const uint8_t* p, size_t n)
{
    uint8_t b[64];
    b[0] = (uint8_t)(label << 4 | msg); b[1] = signal;
    memcpy(b + 2, p, n);
    s_l2(s, s->sig_src_cid, b, 2 + n);
}
static void s_send_key_chunk(sink_t* s)
{
    uint8_t pk[48], c[16];
    memcpy(pk, s->x, 24); memcpy(pk + 24, s->y, 24);
    memcpy(c, pk + 16 * s->chunk, 16);
    s_lmp(s, 62, 1, c, 16);
    ++s->chunk;
}
static void s_confirm(sink_t* s)
{
    uint8_t cb[16];
    br_ssp_f1(s->x, s->peer, 24, s->nb, 0, cb);
    s_lmp(s, 63, 1, cb, 16);
}
static void s_dhkey_check(sink_t* s)
{
    static const uint8_t z[16] = {0};
    const uint8_t iob[3] = {3, 0, 4};
    uint8_t eb[16];
    br_ssp_f3(s->dh, 24, s->nb, s->na, z, iob, B, A, eb);
    s_lmp(s, 65, 1, eb, 16);
    br_ssp_f2(s->dh, 24, s->na, s->nb, 0x62746C6Bu, A, B, s->key);
    s->have_key = 1;
}
static void s_av_step(sink_t* s)
{
    if (!s->sink_int || !(s->sig_up_in && s->sig_up_out)) return;
    if (s->av_step == 0) { s->av_step = 1; s_av(s, 1, 0, 1, NULL, 0); } /* discover */
}

static void sink_l2_frame(sink_t* s, uint16_t cid, const uint8_t* p, size_t n)
{
    if (cid == 0x88) { /* our AVCTP channel: AVRCP CHANGED play-status notification */
        if (n >= 15 && p[1] == 0x11 && p[2] == 0x0E && p[3] == 0x0D && p[9] == 0x31) s->avrcp_changed = p[14];
        return;
    }
    if (cid == 0x0001) {
        for (size_t i = 0; i + 4 <= n;) {
            const uint8_t code = p[i], ident = p[i + 1];
            const uint16_t len = (uint16_t)(p[i + 2] | p[i + 3] << 8);
            const uint8_t* d = p + i + 4;
            i += 4u + len;
            if (code == 0x02) { /* source connects (passive sink) */
                const uint16_t scid = (uint16_t)(d[2] | d[3] << 8);
                const uint16_t mine = s->sig_src_cid ? 0x71 : 0x70;
                if (!s->sig_src_cid) s->sig_src_cid = scid; else s->media_src_cid = scid;
                const uint8_t r[8] = {(uint8_t)mine, 0, (uint8_t)scid, (uint8_t)(scid >> 8), 0, 0, 0, 0};
                s_sig(s, 0x03, ident, r, 8);
                const uint8_t c[8] = {(uint8_t)scid, (uint8_t)(scid >> 8), 0, 0, 1, 2, 0xA0, 0x02};
                s_sig(s, 0x04, ++s->ident, c, 8);
            } else if (code == 0x03 && d[4]) { /* refused */
                if (d[4] == 3) ++s->blocked;
            } else if (code == 0x03 && d[2] == 0x60) { /* our SDP channel */
                s->sdp_src_cid = (uint16_t)(d[0] | d[1] << 8);
                const uint8_t c[8] = {d[0], d[1], 0, 0, 1, 2, 0xA0, 0x02};
                s_sig(s, 0x04, ++s->ident, c, 8);
            } else if (code == 0x09) {
                ++s->early_answers;
            } else if (code == 0x04 && d[0] == 0x60) {
                const uint8_t r[6] = {(uint8_t)s->sdp_src_cid, (uint8_t)(s->sdp_src_cid >> 8), 0, 0, 0, 0};
                s_sig(s, 0x05, ident, r, 6);
                s->sdp_in = 1;
            } else if (code == 0x05 && d[0] == 0x60) {
                s->sdp_out = 1;
            } else if (code == 0x03) { /* response to our connect (sink as initiator) */
                const uint16_t dcid = (uint16_t)(d[0] | d[1] << 8), scid = (uint16_t)(d[2] | d[3] << 8);
                if (scid == 0x70) s->sig_src_cid = dcid; else s->media_src_cid = dcid;
                const uint8_t c[8] = {(uint8_t)dcid, (uint8_t)(dcid >> 8), 0, 0, 1, 2, 0x20, 0x03};
                s_sig(s, 0x04, ++s->ident, c, 8);
            } else if (code == 0x04) { /* source's configure request */
                const uint16_t dcid = (uint16_t)(d[0] | d[1] << 8);
                const uint16_t src = dcid == 0x70 ? s->sig_src_cid : s->media_src_cid;
                const uint8_t r[6] = {(uint8_t)src, (uint8_t)(src >> 8), 0, 0, 0, 0};
                s_sig(s, 0x05, ident, r, 6);
                if (dcid == 0x70) s->sig_up_in = 1; else s->media_up_in = 1;
            } else if (code == 0x05) {
                const uint16_t scid = (uint16_t)(d[0] | d[1] << 8);
                if (scid == 0x70) s->sig_up_out = 1; else s->media_up_out = 1;
            }
        }
        if (s->sdp_in && s->sdp_out && !s->sdp_sent) {
            s->sdp_sent = 1; /* ServiceSearchAttributeRequest: AudioSource, max 24 bytes, all attributes */
            const uint8_t q[] = {0x06, 0x00, 0x01, 0x00, 0x0F, 0x35, 0x03, 0x19, 0x11, 0x0A, 0x00, 24,
                                 0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF, 0x00};
            s_l2(s, s->sdp_src_cid, q, sizeof q);
        }
        s_av_step(s);
        return;
    }
    if (cid == 0x60 && n >= 7 && p[0] == 0x07) { /* SDP response: collect, follow the continuation */
        const int cnt = p[5] << 8 | p[6];
        memcpy(s->sdp_buf + s->sdp_len, p + 7, (size_t)cnt);
        s->sdp_len += cnt;
        ++s->sdp_chunks;
        const uint8_t* cont = p + 7 + cnt;
        if (cont[0]) {
            uint8_t q[32] = {0x06, 0x00, (uint8_t)(1 + s->sdp_chunks), 0x00, 0, 0x35, 0x03, 0x19, 0x11, 0x0A, 0x00, 24,
                             0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF};
            memcpy(q + 19, cont, 1u + cont[0]);
            q[4] = (uint8_t)(14 + 1 + cont[0]);
            s_l2(s, s->sdp_src_cid, q, 19u + 1u + cont[0]);
        } else {
            s->sdp_done = 1;
        }
        return;
    }
    if (cid != 0x70 || n < 2) return; /* AVDTP signaling on our CID 0x70 */
    const uint8_t label = p[0] >> 4, msg = p[0] & 3, signal = p[1] & 0x3F;
    if (msg == 0 && s->aborts) return;
    if (msg == 0) { /* command from the source */
        if (signal == 1) { const uint8_t r[4] = {1 << 2, 1 << 3 /* audio sink */, 2 << 2, 1 << 3}; s_av(s, label, 2, 1, r, 4); }
        else if (signal == 2 || signal == 12) {
            const int seid = p[2] >> 2;
            if (seid >= 1 && seid <= 2) ++s->caps_asked[seid];
            const uint8_t sbc[] = {1, 0, 7, 6, 0, 0, 0xFF, 0xFF, 2, 53, 4, 2, 2, 0};
            const uint8_t aac[] = {1, 0, 7, 8, 0, 2, 0x80, 0x01, 0x8C, 0x84, 0xE2, 0x00};
            if (s->aac_first && seid == 1) s_av(s, label, 2, signal, aac, sizeof aac);
            else s_av(s, label, 2, signal, sbc, sizeof sbc);
        } else if (signal == 3 || signal == 6 || signal == 7 || signal == 9) {
            s_av(s, label, 2, signal, NULL, 0);
            if (signal == 9) ++s->suspends;
            if (signal == 7) { s->started = 1; ++s->starts; }
            if (signal == 7 && s->suspend_once && !s->suspended) {
                s->suspended = 1;
                const uint8_t q = 1 << 2;
                s_av(s, 9, 0, 9, &q, 1); /* SUSPEND our (sink) endpoint */
                s_av(s, 10, 0, 4, &q, 1); /* GET_CONFIGURATION of the source's endpoint (SEID 1) */
            }
            if (signal == 6 && !s->sink_int) { /* passive sink: the source opens the media channel */ }
        }
        return;
    }
    /* responses to the sink's commands (sink as initiator) */
    if (msg == 2 && signal == 4 && n >= 2 + 4 + 6 && p[2] == 1 && p[4] == 7) s->get_config_ok = 1;
    if (msg != 2) return;
    if (signal == 1) { const uint8_t q = 1 << 2; s_av(s, 2, 0, 2, &q, 1); }            /* get caps of the source */
    else if (signal == 2) {                                                             /* configure the source */
        const uint8_t c[] = {1 << 2, 1 << 2, 1, 0, 7, 6, 0, 0, 0x21, 0x15, 2, 20};
        s_av(s, 3, 0, 3, c, sizeof c);
    } else if (signal == 3) { const uint8_t q = 1 << 2; s_av(s, 4, 0, s->aborts ? 10 : 6, &q, 1); } /* open, or abort */
    else if (signal == 6) {                                                             /* media channel */
        const uint8_t c[4] = {0x19, 0, 0x71, 0};
        s_sig(s, 0x02, ++s->ident, c, 4);
    }
}

static void sink_on(sink_t* s, const msg_t* m)
{
    if (m->llid != 3) {
        if (m->llid == 2) s->rx_len = 0;
        memcpy(s->rx + s->rx_len, m->d, m->n);
        s->rx_len += m->n;
        while (s->rx_len >= 4) {
            const int fl = s->rx[0] | s->rx[1] << 8, cid = s->rx[2] | s->rx[3] << 8;
            if (s->rx_len < 4 + fl) break;
            sink_l2_frame(s, (uint16_t)cid, s->rx + 4, (size_t)fl);
            memmove(s->rx, s->rx + 4 + fl, (size_t)(s->rx_len - 4 - fl));
            s->rx_len -= 4 + fl;
        }
        return;
    }
    const uint8_t tid = m->d[0] & 1, op = m->d[0] >> 1;
    const uint8_t* p = m->d + 1;
    if (op == 1) { /* name_req: a name longer than one fragment */
        static const char nm[] = "Soundcore H630 Headphones";
        uint8_t r[16] = {p[0], (uint8_t)(sizeof nm - 1)};
        for (int i = 0; i < 14 && p[0] + i < (int)sizeof nm - 1; ++i) r[2 + i] = (uint8_t)nm[p[0] + i];
        s_lmp(s, 2, tid, r, 16);
    } else if (op == 37) { const uint8_t v[5] = {8, 0x0A, 0, 0x3B, 0x2E}; s_lmp(s, 38, tid, v, 5); }
    else if (op == 39) { const uint8_t f[8] = {0xFF, 0xFF, 0x8F, 0xFE, 0xDB, 0xFF, 0x5B, 0x87}; s_lmp(s, 40, tid, f, 8); }
    else if (op == 51) {
        if (s->role_switch) {
            const uint8_t so[8] = {0}; s_lmp(s, 52, 1, so, 8);
            const uint8_t sw[4] = {0x22, 1, 0, 0}; s_lmp(s, 19, 1, sw, 4);
        } else {
            s_acc(s, tid, 51); s->host_conn_accepted = 1; s_lmp(s, 49, 1, NULL, 0);
        }
    } else if (op == 4 && p[0] == 19) { /* our switch was refused: now accept the host connection */
        s_acc(s, 0, 51); s->host_conn_accepted = 1; s_lmp(s, 49, 1, NULL, 0);
    } else if (op == 49) {
        s->setup_seen = 1;
        if (!s->host_conn_accepted) s->setup_before_accept = 1;
        if (s->sink_int == 2) { /* too early: SDP is open now, AVDTP and AVCTP only after encryption */
            const uint8_t c[3][4] = {{0x01, 0, 0x60, 0}, {0x19, 0, 0x70, 0}, {0x17, 0, 0x72, 0}};
            s->sdp_check = 1;
            for (int i = 0; i < 3; ++i) s_sig(s, 0x02, ++s->ident, c[i], 4);
        }
    } else if (op == 127 && p[0] == 25) { /* io_capability_req */
        if (!s->allow_pairing) { const uint8_t r[3] = {127, 25, 0x18}; s_ext(s, 2, tid, r, 3); return; }
        memcpy(s->iocap_a, p + 1, 3);
        const uint8_t r[3] = {3, 0, 4};
        s_ext(s, 26, tid, r, 3);
        do rnd(s->d, 24); while (!br_p192_private_ok(s->d));
        br_p192_public(s->d, s->x, s->y);
        rnd(s->nb, 16);
        if (s->ssp_skip == 3) memset(s->nb, 0, 16); /* what the source has when no number came */
    } else if (op == 61) { s->peer_len = 0; s_acc(s, tid, 61); }
    else if (op == 62) {
        memcpy(s->peer + s->peer_len, p, 16); s->peer_len += 16; s_acc(s, tid, 62);
        if (s->peer_len == 48) { /* our key now */
            CHECK(br_p192_dhkey(s->d, s->peer, s->peer + 24, s->dh) == 0);
            if (s->ssp_skip == 1) { /* what the source has when no key came */
                memset(s->x, 0, 24); memset(s->dh, 0, 24);
                s_confirm(s);
                return;
            }
            const uint8_t h[3] = {1, 1, 48}; s_lmp(s, 61, 1, h, 3); s->chunk = 0;
        }
    } else if (op == 3 && p[0] == 61) s_send_key_chunk(s);
    else if (op == 3 && p[0] == 62) {
        if (s->chunk < 3) s_send_key_chunk(s);
        else if (s->ssp_skip == 2) s_lmp(s, 64, 1, s->nb, 16);
        else if (s->ssp_skip == 5) { s->ssp_skip = 0; --s->chunk; s_send_key_chunk(s); }
        else s_confirm(s);
    } else if (op == 64) {
        memcpy(s->na, p, 16); s_acc(s, tid, 64);
        if (s->ssp_skip == 3) s_dhkey_check(s);
        else if (s->ssp_skip == 4) { s->ssp_skip = 0; const uint8_t h[3] = {1, 1, 48}; s_lmp(s, 61, 1, h, 3); s->chunk = 0; }
        else s_lmp(s, 64, 1, s->nb, 16);
    } else if (op == 4 && p[0] >= 61 && p[0] <= 65) s->ssp_refused = p[0] << 8 | p[1];
    else if (op == 65) {
        static const uint8_t z[16] = {0};
        uint8_t ea[16];
        br_ssp_f3(s->dh, 24, s->na, s->nb, z, s->iocap_a, A, B, ea);
        CHECK(memcmp(ea, p, 16) == 0);
        s_acc(s, tid, 65);
        s_dhkey_check(s);
    } else if (op == 11) { /* au_rand from the source: sink proves itself, then authenticates the source */
        if (s->wrong_key == 2) return;
        uint8_t sres[4];
        uint8_t k[16];
        memcpy(k, s->key, 16);
        if (s->wrong_key) k[0] ^= 1;
        br_e1(k, p, B, sres, s->aco);
        s_lmp(s, 12, tid, sres, 4);
        if (!s->auth_central_sent) { s->auth_central_sent = 1; rnd(s->rand_b, 16); s_lmp(s, 11, 1, s->rand_b, 16); }
    } else if (op == 12) { /* sres from the source for our rand_b */
        uint8_t sres[4], aco[12];
        br_e1(s->key, s->rand_b, A, sres, aco);
        CHECK(memcmp(sres, p, 4) == 0);
        memcpy(s->aco, aco, 12); /* most recent authentication */
    } else if (op == 16 && s->key_counter && p[0] == 16) {
        const uint8_t sz = 10;
        s_lmp(s, 16, 1, &sz, 1); /* counter-proposal (a new transaction from the peripheral) */
        s->key_size = 10;
    } else if (op == 15 || op == 16) s_acc(s, tid, op);
    else if (op == 2) ++s->early_answers;
    else if (op == 17) {
        uint8_t kc[16], ks[16];
        br_e3(s->key, p, s->aco, kc);
        br_e0_key_reduce(kc, s->key_size ? s->key_size : 16, ks);
        CHECK(memcmp(ks, s->w->kc, 16) == 0);
        s->w->enc_rx_before_start = s->w->enc_mode == 2;
        if (s->enc == 3) { const uint8_t r[2] = {17, 0x25}; s_lmp(s, 4, tid, r, 2); return; }
        if (s->enc == 4) { const uint8_t r[1] = {0}; s_lmp(s, 1, 1, r, 1); s_sig(s, 0x08, ++s->ident, r, 1); } /* name, echo */
        if (s->enc != 1) s->w->enc_from = s->w->to_src.tail + (s->enc == 2);
        s_acc(s, tid, 17);
        if (s->sdp_check && !s->sdp_src_cid) { const uint8_t c[4] = {0x01, 0, 0x60, 0}; s_sig(s, 0x02, ++s->ident, c, 4); } /* SDP */
        if (s->sink_int) { const uint8_t c[4] = {0x19, 0, 0x70, 0}; s_sig(s, 0x02, ++s->ident, c, 4); }
    }
}

static int g_enc; /* sink_t.enc for the next scenario() */
static void run(world_t* w, br_a2dp_t* a, sink_t* s, uint32_t ms)
{
    for (uint32_t step = 0; step < ms; step += 10) {
        msg_t m;
        for (int k = 0; k < 64; ++k) {
            int moved = 0;
            if (q_pop(&w->to_sink, &m)) { sink_on(s, &m); moved = 1; }
            if (q_pop(&w->to_src, &m)) {
                (w->enc_from && w->to_src.head > w->enc_from ? br_a2dp_rx : br_a2dp_rx_plain)(a, m.llid, m.d, m.n);
                moved = 1;
            }
            if (!moved) break;
        }
        w->t += 10;
        br_a2dp_poll(a);
    }
}

static int g_aac_first, g_key_counter, g_suspend_once, g_sdp, g_ssp_skip; /* options for the next scenario() */
static void scenario(int pair, int have_key, const uint8_t* key, int role_switch, int sink_int, int wrong_key,
                     int allow_pairing, world_t* w, sink_t* s, br_a2dp_t* a)
{
    memset(w, 0, sizeof *w);
    memset(s, 0, sizeof *s);
    s->aac_first = g_aac_first; s->key_counter = g_key_counter; s->suspend_once = g_suspend_once; s->sdp_check = g_sdp;
    s->ssp_skip = g_ssp_skip;
    g_aac_first = g_key_counter = g_suspend_once = g_sdp = g_ssp_skip = 0;
    s->w = w; s->allow_pairing = allow_pairing; s->role_switch = role_switch; s->sink_int = sink_int;
    s->wrong_key = wrong_key;
    w->to_src.limit = g_silent_after;
    s->aborts = g_aborts;
    w->to_src.slow = g_slow;
    w->t = g_slow ? 0u - 60000u : 3600000; /* the clock runs since boot, not since the connection, and wraps */
    g_aborts = g_slow = 0;
    br_a2dp_cfg_t cfg;
    memset(&cfg, 0, sizeof cfg);
    memcpy(cfg.own_addr, A, 6); memcpy(cfg.peer_addr, B, 6);
    cfg.pair = (uint8_t)pair;
    if (have_key) { memcpy(cfg.link_key, key, 16); memcpy(s->key, key, 16); cfg.have_key = 1; s->have_key = 1; }
    cfg.max_bitpool = 20;
    s->enc = g_enc;
    g_enc = 0;
    const br_a2dp_io_t io = {w, io_send, io_set_enc, io_rand, io_now, io_event};
    br_a2dp_init(a, &cfg, &io);
    br_a2dp_connected(a);
    run(w, a, s, 20000);
}

/* An SDP client that shares no code with the server. First a data element as text: sequences in {}, UUIDs with a U. All
 * lengths must add up. Returns the element's size, 0 = malformed. */
static size_t de_text(const uint8_t* p, size_t n, char* out, size_t cap)
{
    if (n < 2) return 0;
    const unsigned type = p[0] >> 3, size = p[0] & 7u;
    size_t h = 1, len = (size_t)1 << size;
    if (size >= 5) {
        len = 0;
        for (size_t k = (size_t)1 << (size - 5); k; --k) { if (h >= n) return 0; len = len << 8 | p[h++]; }
    }
    if (len > n - h || (type != 1 && type != 3 && type != 4 && type != 6)) return 0;
    if (type == 3 || type == 6) snprintf(out + strlen(out), cap - strlen(out), type == 3 ? "U" : "{");
    for (size_t i = 0, u = 1; i < len; i += u) {
        if (type != 6) snprintf(out + strlen(out), cap - strlen(out), type == 4 ? "%c" : "%02X", p[h + i]);
        else if (!(u = de_text(p + h + i, len - i, out, cap))) return 0;
        else if (i + u < len) snprintf(out + strlen(out), cap - strlen(out), " ");
    }
    if (type == 6) snprintf(out + strlen(out), cap - strlen(out), "}");
    return h + len;
}
/* The sink opens its SDP channel (0x99, the source's end is 0x43) and says how much it takes. */
static void sdp_open(world_t* w, br_a2dp_t* a, uint16_t mtu)
{
    const uint8_t connect[] = {8, 0, 1, 0, 2, 0x70, 4, 0, 1, 0, 0x99, 0}, cfg_rsp[] = {10, 0, 1, 0, 5, 0x71, 6, 0, 0x43, 0, 0, 0, 0, 0};
    const uint8_t cfg_req[] = {12, 0, 1, 0, 4, 0x72, 8, 0, 0x43, 0, 0, 0, 1, 2, (uint8_t)mtu, (uint8_t)(mtu >> 8)};
    br_a2dp_rx(a, 2, connect, sizeof connect);
    br_a2dp_rx(a, 2, cfg_rsp, sizeof cfg_rsp);
    br_a2dp_rx(a, 2, cfg_req, sizeof cfg_req);
    w->to_sink.head = w->to_sink.tail = 0;
}
static void sdp_close(world_t* w, br_a2dp_t* a)
{
    const uint8_t disconnect[] = {8, 0, 1, 0, 6, 0x73, 4, 0, 0x43, 0, 0x99, 0};
    br_a2dp_rx(a, 2, disconnect, sizeof disconnect);
    w->to_sink.head = w->to_sink.tail = 0;
}
/* One request with its continuation state; the parameters of the answer go to r. Returns the answer's PDU ID. */
static int sdp_ask(world_t* w, br_a2dp_t* a, uint8_t pdu, const uint8_t* q, size_t n, const uint8_t* cont, msg_t* r)
{
    static uint8_t tid;
    uint8_t f[80] = {(uint8_t)(6 + n + cont[0]), 0, 0x43, 0, pdu, 0x5A, ++tid, 0, (uint8_t)(1 + n + cont[0])};
    memcpy(f + 9, q, n);
    memcpy(f + 9 + n, cont, 1u + cont[0]);
    br_a2dp_rx(a, 2, f, 10 + n + cont[0]);
    msg_t m;
    if (!q_pop(&w->to_sink, &m) || m.llid != 2 || m.n < 11 || m.d[2] != 0x99 || m.d[3]) return -1;
    if (m.d[0] + 4 != m.n || m.d[1] || m.d[5] != 0x5A || m.d[6] != tid || m.d[7] || m.d[8] + 9 != m.n) return -1;
    r->n = (uint16_t)(m.n - 9);
    memcpy(r->d, m.d + 9, r->n);
    return m.d[4];
}
/* The attributes `ids` of a handle (PDU 4) or of all records with a pattern (6), read in pieces of at most max bytes */
static const char* sdp_read(world_t* w, br_a2dp_t* a, uint8_t pdu, const uint8_t* what, size_t n, uint16_t max, uint16_t mtu,
                            const uint8_t* ids)
{
    static char text[2048];
    uint8_t q[60], all[1024], cont[17] = {0};
    size_t len = 0;
    memcpy(q, what, n);
    q[n] = (uint8_t)(max >> 8); q[n + 1] = (uint8_t)max;
    memcpy(q + n + 2, ids, 2u + ids[1]);
    text[0] = 0;
    do {
        msg_t r;
        if (sdp_ask(w, a, pdu, q, n + 4 + ids[1], cont, &r) != pdu + 1) return "no answer";
        const size_t k = (size_t)(r.d[0] << 8 | r.d[1]);
        if (r.n + 5 > mtu) return "larger than the MTU";
        if (!k || k > max || k + 3 > r.n || k + 3u + r.d[2 + k] != r.n || r.d[2 + k] > 16) return "malformed answer";
        if (len + k > sizeof all) return "endless";
        memcpy(all + len, r.d + 2, k);
        len += k;
        memcpy(cont, r.d + 2 + k, 1u + r.d[2 + k]);
    } while (cont[0]);
    return de_text(all, len, text, sizeof text) == len ? text : "malformed elements";
}
#define SOURCE_RECORD "{0000 00010001 0001 {U110A} 0004 {{U0100 0019} {U0019 0103}} 0005 {U1002} 0009 {{U110D 0103}} 0100 Tab5 0311 0001}"
#define REMOTE_RECORD "{0000 00010002 0001 {U110C} 0004 {{U0100 0017} {U0017 0100}} 0005 {U1002} 0009 {{U110E 0100}} 0311 0001}"

void run_a2dp_tests(void)
{
    static world_t w;
    static sink_t s;
    static br_a2dp_t a;
    /* S1: Bose-like: role switch first, pairing, the sink opens AVDTP and configures us */
    scenario(1, 0, NULL, 1, 1, 0, 1, &w, &s, &a);
    CHECK(!s.setup_before_accept && s.setup_seen);
    CHECK(w.ev_paired == 1 && memcmp(w.link_key, s.key, 16) == 0);
    CHECK(w.ev_encrypted == 1 && w.enc_mode == 1 && w.enc_rx_before_start);
    CHECK(w.ev_streaming == 1 && w.stream.media_cid == 0x71 && w.stream.max_bitpool == 20 && w.stream.mode == 3);
    CHECK(s.started && !w.ev_failed);
    CHECK(w.ev_name == 1 && strcmp(w.name, "Soundcore H630 Headphones") == 0);
    if (w.ev_failed) fprintf(stderr, "S1 failed: %s\n", w.fail_reason);
    uint8_t key[16];
    memcpy(key, s.key, 16);
    /* S2: stored key, passive sink: we discover and configure (bitpool <= our 20, sink max 53) */
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(w.ev_paired == 0 && w.ev_encrypted == 1 && w.ev_streaming == 1 && !w.ev_failed);
    CHECK(w.stream.media_cid == 0x71 && w.stream.max_bitpool == 20 && w.stream.freq == 44100 && w.stream.blocks == 16);
    if (w.ev_failed) fprintf(stderr, "S2 failed: %s\n", w.fail_reason);
    /* S3: the sink has a different key -> authentication fails */
    scenario(0, 1, key, 0, 0, 1, 0, &w, &s, &a);
    CHECK(w.ev_failed && w.ev_encrypted == 0 && strstr(w.fail_reason, "authentication"));
    { /* ... and it still can't open AVDTP afterwards */
        const uint8_t c[4] = {0x19, 0, 0x70, 0};
        s_sig(&s, 0x02, ++s.ident, c, 4);
        run(&w, &a, &s, 100);
        CHECK(s.blocked == 1 && !a.sig.used);
    }
    /* S3b: another device answers with the sink's address. It has no key, so it leaves au_rand unanswered and asks for
     * AVDTP and AVCTP at once: both refused, and it gets no audio. SDP is open to everyone. */
    scenario(0, 1, key, 0, 2, 2, 0, &w, &s, &a);
    CHECK(s.blocked == 2 && s.sdp_done && w.enc_mode == 0);
    CHECK(!w.ev_streaming && !br_a2dp_streaming(&a) && !a.sig.used && !a.avctp.used);
    if (w.ev_streaming) fprintf(stderr, "S3b: streams without encryption\n");
    /* S3c: the real sink asks too early, is refused, and asks again once the link is encrypted */
    scenario(0, 1, key, 0, 2, 0, 0, &w, &s, &a);
    CHECK(s.blocked == 2 && s.sdp_done && w.ev_encrypted == 1 && w.enc_mode == 1);
    CHECK(w.ev_streaming == 1 && s.started && !w.ev_failed);
    if (w.ev_failed) fprintf(stderr, "S3c failed: %s\n", w.fail_reason);
    /* S4: pairing refused (sink not in pairing mode) */
    scenario(1, 0, NULL, 0, 1, 0, 0, &w, &s, &a);
    CHECK(w.ev_failed && strstr(w.fail_reason, "pairing"));
    /* S5: AAC endpoint listed first, then SBC: the source skips to SEID 2 */
    g_aac_first = 1;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(s.caps_asked[1] == 1 && s.caps_asked[2] == 1 && w.ev_streaming == 1 && !w.ev_failed);
    if (w.ev_failed) fprintf(stderr, "S5 failed: %s\n", w.fail_reason);
    /* S6: the sink proposes a 10-byte encryption key: both reduce Kc to 10 bytes (checked in the sink at start_enc) */
    g_key_counter = 1;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(a.key_size == 10 && w.ev_encrypted == 1 && w.ev_streaming == 1 && !w.ev_failed);
    if (w.ev_failed) fprintf(stderr, "S6 failed: %s\n", w.fail_reason);
    /* S6b: a device that had the real sink answer au_rand, but has no key itself. It can accept encryption in the clear,
     * but nothing it sends after that counts: no AVDTP, and no keys over AVCTP */
    g_enc = 1;
    scenario(0, 1, key, 0, 1, 0, 0, &w, &s, &a);
    CHECK(w.enc_mode == 1 && !w.ev_streaming && !a.sig.up);
    static const uint8_t pause_key[4][14] = {{8, 0, 1, 0, 2, 0x66, 4, 0, 0x17, 0, 0x88, 0},           /* connect */
                                             {10, 0, 1, 0, 5, 1, 6, 0, 0x44, 0, 0, 0, 0, 0},          /* configured */
                                             {8, 0, 1, 0, 4, 0x67, 4, 0, 0x44, 0, 0, 0},              /* configure */
                                             {8, 0, 0x44, 0, 0x30, 0x11, 0x0e, 0, 0x48, 0x7c, 0x46, 0}}; /* pause */
    for (int i = 0; i < 4; ++i) br_a2dp_rx_plain(&a, 2, pause_key[i], 4u + pause_key[i][0]);
    CHECK(!a.avctp.used && w.ev_remote == 0);
    /* S6c: only the accept is in the clear, or rather its first copy, which is the one the C6 logs */
    g_enc = 2;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(w.ev_encrypted == 1 && w.ev_streaming == 1 && !w.ev_failed);
    /* S6d: what the sink sent in the clear just before its accept is still answered */
    g_enc = 4;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(s.early_answers == 2 && w.ev_streaming == 1 && !w.ev_failed);
    /* S6e: a sink that refuses encryption says so in the clear */
    g_enc = 3;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(w.ev_failed == 1 && !strcmp(w.fail_reason, "encryption refused") && w.ev_encrypted == 0);
    /* S7: the sink suspends once streaming started: the source answers GET_CONFIGURATION and restarts the stream */
    g_suspend_once = 1;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(s.suspended && w.ev_suspended == 1 && s.get_config_ok && !w.ev_failed);
    /* ... and the source honours the pause: no START of its own, however long it waits */
    CHECK(s.starts == 1 && w.ev_streaming == 1 && !br_a2dp_streaming(&a));
    if (w.ev_failed) fprintf(stderr, "S7 failed: %s\n", w.fail_reason);
    /* the application resumes (local play, or the headset's play key) */
    CHECK(br_a2dp_start(&a) == 1);
    run(&w, &a, &s, 1000);
    CHECK(s.starts == 2 && w.ev_streaming == 2 && br_a2dp_streaming(&a) && !w.ev_failed);
    /* S7b: source-initiated SUSPEND (nothing to play / headset pause key), then START again */
    CHECK(br_a2dp_suspend(&a) == 1 && !br_a2dp_streaming(&a));
    {
        uint8_t f[64], sbc[35] = {0x9C};
        CHECK(br_a2dp_media_frame(&a, 1, 0, sbc, sizeof sbc, 1, f, sizeof f) == 0); /* no media while suspending */
    }
    run(&w, &a, &s, 1000);
    CHECK(s.suspends == 1 && w.ev_suspended == 2 && !br_a2dp_streaming(&a) && br_a2dp_suspend(&a) == 0);
    run(&w, &a, &s, 15000);
    CHECK(s.starts == 2 && w.ev_streaming == 2); /* stays suspended */
    CHECK(br_a2dp_start(&a) == 1);
    run(&w, &a, &s, 1000);
    CHECK(s.starts == 3 && w.ev_streaming == 3 && br_a2dp_streaming(&a) && !w.ev_failed);
    run(&w, &a, &s, 600000);
    CHECK(w.ev_streaming == 3 && br_a2dp_streaming(&a) && !w.ev_failed); /* ... and goes on */
    /* S7c: a suspended stream may rest for as long as it likes, but a START has to be answered within 60 s */
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(br_a2dp_suspend(&a) == 1);
    run(&w, &a, &s, 600000);
    CHECK(w.ev_suspended == 1 && !w.ev_failed);
    w.to_src.limit = w.to_src.tail;
    CHECK(br_a2dp_start(&a) == 1);
    run(&w, &a, &s, 59000);
    CHECK(!w.ev_failed);
    run(&w, &a, &s, 2000);
    CHECK(w.ev_failed == 1 && w.ev_streaming == 1);
    /* ... while an unanswered SUSPEND is left to the application, which flushes the link and tries again */
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    w.to_src.limit = w.to_src.tail;
    CHECK(br_a2dp_suspend(&a) == 1);
    run(&w, &a, &s, 70000);
    CHECK(!w.ev_failed && br_a2dp_suspend(&a) == 1);
    /* ... and START also fails if the sink accepts it, but has closed the media channel before that */
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    CHECK(br_a2dp_suspend(&a) == 1);
    run(&w, &a, &s, 1000);
    CHECK(br_a2dp_start(&a) == 1);
    const uint8_t media_gone[] = {8, 0, 1, 0, 6, 0x55, 4, 0, 0x42, 0, 0x71, 0};
    br_a2dp_rx(&a, 2, media_gone, sizeof media_gone);
    run(&w, &a, &s, 70000);
    CHECK(s.starts == 2 && w.ev_failed == 1 && w.ev_streaming == 1);
    /* S7d: the sink goes silent after each of its messages in turn: the source gives up after 60 s at every step, with
     * a saved key (sink passive, or opening AVDTP itself) and while pairing */
    int before_stream = 0;
    for (int kind = 0; kind < 3; ++kind) {
        int silent = 0;
        for (g_silent_after = 1; g_silent_after < 100; ++g_silent_after) {
            scenario(kind == 2, kind != 2, key, 0, kind == 1, 0, kind == 2, &w, &s, &a);
            if (w.ev_streaming) break;
            CHECK(!w.ev_failed); /* 20 s: too early to give up */
            run(&w, &a, &s, 50000);
            CHECK(w.ev_failed == 1 && strstr(w.fail_reason, "stopped answering"));
            ++silent;
        }
        CHECK(silent >= 20 && w.ev_streaming == 1);
        if (kind == 0) before_stream = silent;
    }
    /* S7e: the sink closes (8), suspends (9) or aborts (10) the stream instead of answering our first START: also a rest,
     * not a failure */
    for (uint8_t signal = 8; signal <= 10; ++signal) {
        g_silent_after = before_stream;
        scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
        g_silent_after = 0;
        const uint8_t cmd[] = {3, 0, 0x41, 0, 0x90, signal, 1 << 2};
        br_a2dp_rx(&a, 2, cmd, sizeof cmd);
        run(&w, &a, &s, 600000);
        CHECK(w.ev_suspended == 1 && !w.ev_streaming && !w.ev_failed);
    }
    /* S7f: the sink configures the source, but aborts before the stream starts: our own DISCOVER after that needs an
     * answer again */
    g_aborts = 1;
    scenario(0, 1, key, 0, 1, 0, 0, &w, &s, &a);
    CHECK(w.ev_suspended == 1 && !w.ev_failed);
    run(&w, &a, &s, 50000);
    CHECK(w.ev_failed == 1 && strstr(w.fail_reason, "stopped answering"));
    /* S7g: 24 s per reply takes longer than a minute across the key chunks and channel setup. */
    for (int trial = 0; trial < 4; ++trial) {
        const int pair = trial & 1;
        g_slow = 1;
        g_aac_first = trial >= 2;
        scenario(pair, !pair, key, 0, 0, 0, pair, &w, &s, &a);
        for (int i = 0; i < 60; ++i) {
            w.to_src.hold = 0;
            run(&w, &a, &s, trial >= 2 ? 24000 : 11000);
        }
        CHECK(w.ev_streaming == 1 && !w.ev_failed);
    }
    /* S7h: the first pending response buys another minute. Repeating it cannot keep us waiting forever. */
    g_slow = 1;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    for (int i = 0; i < 60 && !a.sig.used; ++i) {
        w.to_src.hold = 0;
        run(&w, &a, &s, 3000);
    }
    CHECK(a.sig.used && !a.sig.dcid && !w.ev_failed);
    w.to_src.hold = 1;
    const uint8_t pending[] = {12, 0, 1, 0, 3, a.ident, 8, 0, 0, 0, 0x41, 0, 1, 0, 0, 0};
    run(&w, &a, &s, 40000);
    br_a2dp_rx(&a, 2, pending, sizeof pending);
    run(&w, &a, &s, 40000);
    CHECK(!w.ev_failed);
    br_a2dp_rx(&a, 2, pending, sizeof pending);
    run(&w, &a, &s, 21000);
    CHECK(w.ev_failed == 1 && strstr(w.fail_reason, "stopped answering"));
    /* S8: the sink reads our SDP record first (in 24-byte pieces): A2DP Source over AVDTP 1.3, then streams */
    g_sdp = 1;
    scenario(0, 1, key, 0, 0, 0, 0, &w, &s, &a);
    {
        static const uint8_t src_uuid[] = {0x19, 0x11, 0x0A}, avdtp[] = {0x19, 0x00, 0x19, 0x09, 0x01, 0x03};
        int has_src = 0, has_avdtp = 0;
        for (int i = 0; i + 6 <= s.sdp_len; ++i) {
            has_src |= !memcmp(s.sdp_buf + i, src_uuid, 3);
            has_avdtp |= !memcmp(s.sdp_buf + i, avdtp, 6);
        }
        CHECK(s.sdp_done && s.sdp_chunks >= 3 && s.sdp_buf[0] == 0x35 && s.sdp_buf[2] == 0x35);
        CHECK(s.sdp_len == 2 + s.sdp_buf[1] && has_src && has_avdtp);
        CHECK(w.ev_streaming == 1 && !w.ev_failed);
    }
    /* S9: pairing messages out of order (a step left out, or the key sent again): refused, and no key is made */
    for (int skip = 1; skip <= 5; ++skip) {
        static const uint8_t refused[] = {63, 64, 65, 61, 62};
        g_ssp_skip = skip;
        scenario(1, 0, NULL, 0, 1, 0, 1, &w, &s, &a);
        CHECK(!w.ev_paired && !a.cfg.have_key);
        CHECK(w.ev_failed == 1 && strstr(w.fail_reason, "out of order"));
        CHECK(s.ssp_refused == (refused[skip - 1] << 8 | 0x24));
        if (w.ev_paired || !w.ev_failed) fprintf(stderr, "S9 step %d: paired %d failed %d\n", skip, w.ev_paired, w.ev_failed);
    }
    /* media frame */
    scenario(0, 1, key, 0, 1, 0, 0, &w, &s, &a);
    uint8_t f[128], sbc[35] = {0x9C};
    const size_t n = br_a2dp_media_frame(&a, 7, 896, sbc, sizeof sbc, 1, f, sizeof f);
    CHECK(n == 4 + 13 + 35 && f[2] == 0x71 && f[4] == 0x80 && f[7] == 7 && f[16] == 1);
    /* Headset remote controls: the sink opens AVCTP (PSM 0x17); AVRCP pass-through keys reach the application and
     * are answered with the AVRCP profile ID; the stream itself is only suspended by the application. */
    w.to_sink.head = w.to_sink.tail = 0;
    const int suspended = w.ev_suspended, streams = w.ev_streaming;
    const uint8_t avctp_connect[] = {8, 0, 1, 0, 2, 0x66, 4, 0, 0x17, 0, 0x88, 0};
    msg_t reply;
    const uint8_t name_req[] = {1 << 1 | 1, 0}, detach[] = {7 << 1 | 1, 0x13};
    br_a2dp_rx_plain(&a, 2, avctp_connect, sizeof avctp_connect); /* unencrypted: dropped now */
    br_a2dp_rx_plain(&a, 3, name_req, sizeof name_req);
    br_a2dp_rx_plain(&a, 3, detach, sizeof detach);
    CHECK(!q_pop(&w.to_sink, &reply) && !a.avctp.used && br_a2dp_streaming(&a) && !w.ev_failed);
    br_a2dp_rx(&a, 2, avctp_connect, sizeof avctp_connect);
    CHECK(q_pop(&w.to_sink, &reply) && reply.n == 16);
    CHECK(reply.d[4] == 3 && reply.d[5] == 0x66 && reply.d[8] == 0x44 && reply.d[10] == 0x88 && reply.d[12] == 0);
    CHECK(q_pop(&w.to_sink, &reply) && reply.d[4] == 4 && reply.d[8] == 0x88); /* our configure request */
    const uint8_t cfg_rsp[] = {10, 0, 1, 0, 5, reply.d[5], 6, 0, 0x44, 0, 0, 0, 0, 0};
    br_a2dp_rx(&a, 2, cfg_rsp, sizeof cfg_rsp);
    const uint8_t cfg_req[] = {8, 0, 1, 0, 4, 0x67, 4, 0, 0x44, 0, 0, 0};
    br_a2dp_rx(&a, 2, cfg_req, sizeof cfg_req);
    CHECK(q_pop(&w.to_sink, &reply) && reply.d[4] == 5 && reply.d[5] == 0x67 && reply.d[12] == 0);
    uint8_t control[] = {8, 0, 0x44, 0, 0x30, 0x11, 0x0e, 0, 0x48, 0x7c, 0x46, 0}; /* PASS THROUGH pause, pressed */
    br_a2dp_rx_plain(&a, 2, control, sizeof control);
    CHECK(w.ev_remote == 0 && !q_pop(&w.to_sink, &reply));
    br_a2dp_rx(&a, 2, control, sizeof control);
    CHECK(w.ev_remote == 1 && w.remote.operation == 0x46 && w.remote.pressed == 1);
    CHECK(q_pop(&w.to_sink, &reply) && reply.n == 12 && reply.d[2] == 0x88);
    CHECK(reply.d[4] == 0x32 && reply.d[5] == 0x11 && reply.d[6] == 0x0E && reply.d[7] == 0x09 && reply.d[10] == 0x46);
    control[10] = 0x46 | 0x80; /* released: accepted, no second action */
    br_a2dp_rx(&a, 2, control, sizeof control);
    CHECK(w.ev_remote == 2 && w.remote.pressed == 0 && q_pop(&w.to_sink, &reply));
    CHECK(br_a2dp_streaming(&a) && !w.ev_failed && w.ev_suspended == suspended && w.ev_streaming == streams);
    /* play-status notification: INTERIM playing now, CHANGED paused once the stream is suspended */
    const uint8_t notify[] = {18, 0, 0x44, 0, 0x10, 0x11, 0x0e, 0x03, 0x48, 0x00, 0x00, 0x19, 0x58, 0x31, 0,
                              0, 5, 0x01, 0, 0, 0, 0};
    br_a2dp_rx(&a, 2, notify, sizeof notify);
    CHECK(q_pop(&w.to_sink, &reply) && reply.d[4] == 0x12 && reply.d[5] == 0x11 && reply.d[7] == 0x0F && reply.d[18] == 0x01);
    CHECK(br_a2dp_suspend(&a) == 1);
    run(&w, &a, &s, 500);
    CHECK(w.ev_suspended == suspended + 1 && s.avrcp_changed == 0x02 && !w.ev_failed);
    CHECK(br_a2dp_start(&a) == 1);
    run(&w, &a, &s, 500);
    CHECK(br_a2dp_streaming(&a) && w.ev_streaming == streams + 1);
    /* SDP: the record of the A2DP source and the one of the AVRCP target, which a headset looks up before it opens AVCTP.
     * Whatever the size of the pieces and the sink's MTU, the same attributes arrive. */
    static const uint8_t every[] = {0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF}, some[] = {0x35, 12, 9, 0, 1, 9, 0, 9, 9, 0, 13, 9, 3, 0x11};
    static const struct { const uint8_t* ids; uint8_t pdu, n, what[20]; const char* text; } reads[] = {
        {every, 6, 5, {0x35, 3, 0x19, 0x11, 0x0A}, "{" SOURCE_RECORD "}"},
        {every, 6, 5, {0x35, 3, 0x19, 0x11, 0x0D}, "{" SOURCE_RECORD "}"},
        {every, 6, 5, {0x35, 3, 0x19, 0x00, 0x19}, "{" SOURCE_RECORD "}"},
        {every, 6, 5, {0x35, 3, 0x19, 0x11, 0x0C}, "{" REMOTE_RECORD "}"},
        {every, 6, 5, {0x35, 3, 0x19, 0x00, 0x17}, "{" REMOTE_RECORD "}"},                               /* BTstack */
        {some, 6, 5, {0x35, 3, 0x19, 0x11, 0x0E}, "{{0001 {U110C} 0009 {{U110E 0100}} 0311 0001}}"},     /* ESP-IDF */
        {every, 6, 5, {0x35, 3, 0x19, 0x01, 0x00}, "{" SOURCE_RECORD " " REMOTE_RECORD "}"},             /* BlueZ */
        {every, 6, 5, {0x35, 3, 0x19, 0x10, 0x02}, "{" SOURCE_RECORD " " REMOTE_RECORD "}"},
        {every, 6, 8, {0x35, 6, 0x19, 0x01, 0x00, 0x19, 0x00, 0x17}, "{" REMOTE_RECORD "}"},
        {every, 6, 8, {0x35, 6, 0x19, 0x11, 0x0A, 0x19, 0x11, 0x0C}, "{}"},
        {every, 6, 5, {0x35, 3, 0x19, 0x11, 0x0F}, "{}"},
        {every, 6, 7, {0x35, 5, 0x1A, 0, 0, 0x11, 0x0C}, "{" REMOTE_RECORD "}"},
        {every, 6, 19, {0x35, 17, 0x1C, 0, 0, 0x11, 0x0C, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB}, "{" REMOTE_RECORD "}"},
        {every, 4, 4, {0, 1, 0, 1}, SOURCE_RECORD},
        {every, 4, 4, {0, 1, 0, 2}, REMOTE_RECORD},
        {some, 4, 4, {0, 1, 0, 2}, "{0001 {U110C} 0009 {{U110E 0100}} 0311 0001}"},
    };
    static const uint16_t mtus[] = {48, 128, 672};
    static const uint8_t first[1] = {0};
    for (size_t m = 0; m < sizeof mtus / sizeof mtus[0]; ++m) {
        sdp_open(&w, &a, mtus[m]);
        for (size_t i = 0; i < sizeof reads / sizeof reads[0]; ++i)
            for (uint32_t max = 7; max <= 0xFFFF; max += max < 200 ? 1 : 65335) {
                const char* got = sdp_read(&w, &a, reads[i].pdu, reads[i].what, reads[i].n, (uint16_t)max, mtus[m], reads[i].ids);
                CHECK(!strcmp(got, reads[i].text));
                if (strcmp(got, reads[i].text)) {
                    fprintf(stderr, "SDP read %u, MTU %u, max %u: %s\n", (unsigned)i, mtus[m], (unsigned)max, got);
                    break;
                }
            }
        /* handles only: no more than the sink asks for, the A2DP source first */
        static const uint8_t both[] = {0, 2, 0, 2, 0, 1, 0, 1, 0, 1, 0, 2, 0}, remote[] = {0, 1, 0, 1, 0, 1, 0, 2, 0};
        for (uint32_t max = 0; max <= 0xFFFF; max += max < 4 ? 1 : 65531) {
            const uint8_t l2cap[] = {0x35, 3, 0x19, 0x01, 0x00, (uint8_t)(max >> 8), (uint8_t)max};
            const uint8_t target[] = {0x35, 3, 0x19, 0x11, 0x0C, (uint8_t)(max >> 8), (uint8_t)max};
            const uint8_t n = max < 2 ? (uint8_t)max : 2;
            CHECK(sdp_ask(&w, &a, 2, l2cap, sizeof l2cap, first, &reply) == 3 && reply.n == 5 + 4 * n);
            CHECK(reply.d[1] == n && reply.d[3] == n && !memcmp(reply.d + 4, both + 4, 4u * n) && !reply.d[4 + 4 * n]);
            CHECK(sdp_ask(&w, &a, 2, target, sizeof target, first, &reply) == 3 && reply.n == (n ? 9 : 5));
            CHECK(!n || !memcmp(reply.d, remote, sizeof remote));
        }
        for (uint8_t handle = 0; handle < 6; ++handle) { /* 1 and 2 exist */
            const uint8_t q[] = {0, 1, 0, handle, 0, 100, 0x35, 3, 9, 0, 0};
            const int pdu = sdp_ask(&w, &a, 4, q, sizeof q, first, &reply);
            CHECK(handle == 1 || handle == 2 ? pdu == 5 : pdu == 1 && reply.n == 2 && reply.d[1] == 2);
        }
        sdp_close(&w, &a);
    }
    /* the answer to a search for the A2DP source, as it was with that record alone */
    static const uint8_t source[] = {
        0x00, 0x4D, 0x35, 0x4B, 0x35, 0x49, 0x09, 0x00, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x01, 0x09, 0x00, 0x01, 0x35, 0x03, 0x19,
        0x11, 0x0A, 0x09, 0x00, 0x04, 0x35, 0x10, 0x35, 0x06, 0x19, 0x01, 0x00, 0x09, 0x00, 0x19, 0x35, 0x06, 0x19, 0x00, 0x19,
        0x09, 0x01, 0x03, 0x09, 0x00, 0x05, 0x35, 0x03, 0x19, 0x10, 0x02, 0x09, 0x00, 0x09, 0x35, 0x08, 0x35, 0x06, 0x19, 0x11,
        0x0D, 0x09, 0x01, 0x03, 0x09, 0x01, 0x00, 0x25, 0x04, 'T', 'a', 'b', '5', 0x09, 0x03, 0x11, 0x09, 0x00, 0x01, 0x00};
    const uint8_t a2dp[] = {0x35, 3, 0x19, 0x11, 0x0A, 0xFF, 0xFF, 0x35, 5, 0x0A, 0, 0, 0xFF, 0xFF};
    sdp_open(&w, &a, 672);
    CHECK(sdp_ask(&w, &a, 6, a2dp, sizeof a2dp, first, &reply) == 7);
    CHECK(reply.n == sizeof source && !memcmp(reply.d, source, sizeof source));
    /* UNIT INFO and SUBUNIT INFO (AVRCP 1.6.2 figures 25.1 to 25.4), GetCapabilities: company IDs, events */
    static const struct { uint8_t qn, q[11], rn, r[15]; } info[] = {
        {8, {1, 0xFF, 0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, 8, {0x0C, 0xFF, 0x30, 7, 0x48, 0x00, 0x19, 0x58}},
        {8, {1, 0xFF, 0x31, 7, 0xFF, 0xFF, 0xFF, 0xFF}, 8, {0x0C, 0xFF, 0x31, 7, 0x48, 0xFF, 0xFF, 0xFF}},
        {11, {1, 0x48, 0, 0x00, 0x19, 0x58, 0x10, 0, 0, 1, 2}, 15, {0x0C, 0x48, 0, 0x00, 0x19, 0x58, 0x10, 0, 0, 5, 2, 1, 0x00, 0x19, 0x58}},
        {11, {1, 0x48, 0, 0x00, 0x19, 0x58, 0x10, 0, 0, 1, 3}, 13, {0x0C, 0x48, 0, 0x00, 0x19, 0x58, 0x10, 0, 0, 3, 3, 1, 1}},
    };
    for (size_t i = 0; i < sizeof info / sizeof info[0]; ++i) {
        uint8_t q[18] = {(uint8_t)(3 + info[i].qn), 0, 0x44, 0, 0x50, 0x11, 0x0E};
        memcpy(q + 7, info[i].q, info[i].qn);
        br_a2dp_rx(&a, 2, q, 7u + info[i].qn);
        CHECK(q_pop(&w.to_sink, &reply) && reply.n == 7 + info[i].rn && reply.d[0] == 3 + info[i].rn && reply.d[2] == 0x88);
        CHECK(reply.d[4] == 0x52 && reply.d[5] == 0x11 && reply.d[6] == 0x0E && !memcmp(reply.d + 7, info[i].r, info[i].rn));
    }
    /* The peer must reserve for task-based payload STOP processing, on all
     * feature-exchange paths (Core Vol 2 Part C 3.3, bits20..22). */
    br_a2dp_connected(&a);
    int got_features_req = 0;
    while (q_pop(&w.to_sink, &reply)) {
        if (reply.llid == 3 && reply.d[0] >> 1 == 39) {
            CHECK(reply.n == 9 && (reply.d[3] & 0x70) == 0x70);
            got_features_req = 1;
        }
    }
    CHECK(got_features_req);
    const uint8_t features_req[9] = {39 << 1};
    br_a2dp_rx(&a, 3, features_req, sizeof features_req);
    CHECK(q_pop(&w.to_sink, &reply) && reply.llid == 3 && reply.d[0] >> 1 == 40);
    CHECK(reply.n == 9 && (reply.d[3] & 0x70) == 0x70);
    const uint8_t extended_req[] = {127 << 1, 3, 0, 1};
    br_a2dp_rx(&a, 3, extended_req, sizeof extended_req);
    CHECK(q_pop(&w.to_sink, &reply) && reply.llid == 3 && reply.d[0] >> 1 == 127 && reply.d[1] == 4);
    CHECK(reply.n == 12 && reply.d[2] == 0 && (reply.d[6] & 0x70) == 0x70);

}
