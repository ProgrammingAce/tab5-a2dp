#pragma once

#include <algorithm>

#include "br/br_a2dp_src.h"

namespace a2dp_native {

// What a sink's SBC configuration and MTU leave to the encoder. The sink picks both, so any value can turn up here.
//
// The C6 takes frames of up to 64 bytes, but four of them have to fit into one command of 250 bytes: that leaves 61.
constexpr int kSbcFrameMax = 61;
constexpr int kMediaHeader = BR_A2DP_MEDIA_HEADER;

inline int sbc_frame_bytes(const br_a2dp_stream_t& st, int bitpool) { return br_sbc_frame_bytes(&st, bitpool); }
inline int sbc_max_bitpool(const br_a2dp_stream_t& st, int bytes) { return br_sbc_max_bitpool(&st, bytes); }

// The bitpool to encode with when we would like `want`: inside the sink's range. The engine only streams with a range
// that we can meet, given kSbcFrameMax and the sink's MTU. Should one get here all the same, the frame's length wins.
inline int sbc_bitpool(const br_a2dp_stream_t& st, int want) {
    const int fits = sbc_max_bitpool(st, std::min(kSbcFrameMax, st.media_mtu - kMediaHeader));
    return std::min(fits, std::max(2, std::max<int>(st.min_bitpool, std::min<int>(want, st.max_bitpool))));
}

// Frames of `frame_bytes` in one media packet: `most`, or as many as the sink's MTU allows.
inline int sbc_frames_per_packet(const br_a2dp_stream_t& st, int frame_bytes, int most) {
    return std::max(1, std::min(most, (st.media_mtu - kMediaHeader) / frame_bytes));
}

}  // namespace a2dp_native
