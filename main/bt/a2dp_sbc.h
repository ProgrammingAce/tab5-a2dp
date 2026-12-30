#pragma once

#include <algorithm>

#include "br/br_a2dp_src.h"

namespace a2dp_native {

// What a sink's SBC configuration and MTU leave to the encoder. The sink picks both, so any value can turn up here.
//
// The C6 takes frames of up to 64 bytes, but four of them have to fit into one command of 250 bytes: that leaves 61.
constexpr int kSbcFrameMax = 61;
constexpr int kMediaHeader = 13;  // RTP header (12 bytes) and SBC payload header (1)

// Bytes of one SBC frame (A2DP 12.9): header, scale factors, then the samples. Dual channel spends the bitpool twice.
constexpr int sbc_frame_bytes(const br_a2dp_stream_t& st, int bitpool) {
    return 4 + st.subbands * (st.mode == 0 ? 1 : 2) / 2 +
           ((st.mode == 3 ? st.subbands : 0) + st.blocks * bitpool * (st.mode == 1 ? 2 : 1) + 7) / 8;
}

// The largest bitpool whose frame has at most `bytes` bytes, but not less than 2, the smallest there is. A subband takes
// 16 bits per channel at most: with more to give away than that, SBC_Encoder() never returns.
inline int sbc_max_bitpool(const br_a2dp_stream_t& st, int bytes) {
    int bitpool = st.subbands * (st.mode < 2 ? 16 : 32);
    while (bitpool > 2 && sbc_frame_bytes(st, bitpool) > bytes) --bitpool;
    return bitpool;
}

// The bitpool to encode with when we would like `want`: inside the sink's range, unless its frame would be too long for
// the C6 or for the sink's MTU.
inline int sbc_bitpool(const br_a2dp_stream_t& st, int want) {
    const int fits = sbc_max_bitpool(st, std::min(kSbcFrameMax, st.media_mtu - kMediaHeader));
    return std::min(fits, std::max(2, std::max<int>(st.min_bitpool, std::min<int>(want, st.max_bitpool))));
}

// Frames of `frame_bytes` in one media packet: `most`, or as many as the sink's MTU allows.
inline int sbc_frames_per_packet(const br_a2dp_stream_t& st, int frame_bytes, int most) {
    return std::max(1, std::min(most, (st.media_mtu - kMediaHeader) / frame_bytes));
}

}  // namespace a2dp_native
