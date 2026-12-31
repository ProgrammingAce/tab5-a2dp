#pragma once

#include <cstdint>

namespace a2dp_native {

// Observe successful delivery, not signal quality. Empty queues, missing
// telemetry and transitions out of Streaming must reset the observation.
class AudioProgress {
public:
    void reset() { watching_ = false; }

    // slots counts the slots we have sent in, missed those that got no readable reply. The C6 counts missed from 0
    // again when it resets its FIFO, so a smaller number starts a new window like an ACK does.
    bool stalled(int64_t now_us, uint32_t acked, bool pending, uint32_t slots = 0, uint32_t missed = 0) {
        if (!pending) { reset(); return false; }
        if (!watching_ || acked != acked_ || now_us < since_us_) last_ack_us_ = now_us;
        if (!watching_ || acked != acked_ || static_cast<int32_t>(missed - missed_) < 0 || now_us < since_us_) {
            watching_ = true;
            acked_ = acked;
            since_us_ = now_us;
            slots_ = slots;
            missed_ = missed;
            return false;
        }
        return now_us - since_us_ >= 2000000;
    }

    // The reason for a stall: a headset that refuses media still answers, so when more than half of
    // the replies since the last ACK are missing it is the radio. 41 % missing still carried media.
    bool dropout(uint32_t slots, uint32_t missed) const { return missed - missed_ > (slots - slots_) / 2; }

    // After a stall: true if it is a dropout that we still sit out, and then the next 2 s start. A reply now and then
    // keeps the link alive for as long as it lasts, so there is an end to that: 10 s after the last ACK. Without any
    // reply the C6 ends the link after 5 s.
    bool sit_out(int64_t now_us, uint32_t slots, uint32_t missed) {
        if (!dropout(slots, missed) || now_us - last_ack_us_ >= 10000000) return false;
        since_us_ = now_us;
        slots_ = slots;
        missed_ = missed;
        return true;
    }

private:
    bool watching_ = false;
    uint32_t acked_ = 0;
    int64_t since_us_ = 0;     // start of the window
    int64_t last_ack_us_ = 0;  // or when we began to watch; a new window for another reason leaves it alone
    uint32_t slots_ = 0, missed_ = 0;
};

}  // namespace a2dp_native
