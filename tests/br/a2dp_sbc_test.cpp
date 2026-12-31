// The limits of bt/a2dp_sbc.h against the project's encoder, for every channel mode, block and subband count, bitpool.
#include "bt/a2dp_sbc.h"
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" {
#include "sbc_encoder.h"
}

using namespace a2dp_native;

// Encodes one loud frame and returns its length. The bytes behind it must stay untouched.
static int encode(const br_a2dp_stream_t& st, int bitpool) {
    static SBC_ENC_PARAMS enc;
    static uint8_t out[600];
    std::memset(&enc, 0, sizeof enc);
    std::memset(out, 0xA5, sizeof out);
    enc.s16SamplingFreq = SBC_sf44100;
    enc.s16ChannelMode = st.mode;
    enc.s16NumOfSubBands = st.subbands;
    enc.s16NumOfChannels = st.mode == 0 ? 1 : 2;
    enc.s16NumOfBlocks = st.blocks;
    enc.s16AllocationMethod = st.alloc;
    enc.sbc_mode = SBC_MODE_STD;
    SBC_Encoder_Init(&enc);
    enc.s16BitPool = static_cast<SINT16>(bitpool);
    for (int i = 0; i < st.blocks * st.subbands * enc.s16NumOfChannels; ++i)
        enc.as16PcmBuffer[i] = static_cast<SINT16>((i * 7919) % 60001 - 30000);
    enc.pu8Packet = out;
    SBC_Encoder(&enc);
    const int n = enc.u16PacketLength;
    assert(out[0] == 0x9C && out[2] == bitpool);
    for (int i = n; i < n + 32; ++i) assert(out[i] == 0xA5);
    return n;
}

int main() {
    static const uint16_t mtus[] = {0, 48, 100, 512, 672, 65535};  // 48 is the least L2CAP allows
    static const uint8_t maxima[] = {0, 13, 20, 255};
    int encoded = 0;
    for (int config = 0; config < 64; ++config) {
        br_a2dp_stream_t st = br_a2dp_stream_t();
        st.mode = config & 3;
        st.blocks = static_cast<uint8_t>(4 + 4 * (config >> 2 & 3));
        st.subbands = config & 16 ? 8 : 4;
        st.alloc = config >> 5 & 1;
        const int usable = st.subbands * (st.mode < 2 ? 16 : 32);  // above this the encoder doesn't return
        // The length is right for every bitpool the encoder can use up (at most 250 in SBC).
        for (int bitpool = 2; bitpool <= 250 && bitpool <= usable; ++bitpool, ++encoded)
            assert(encode(st, bitpool) == sbc_frame_bytes(st, bitpool));
        // The largest bitpool fits, and one more doesn't (or the encoder could not use it up).
        for (int bytes = 0; bytes <= 64; ++bytes) {
            const int most = sbc_max_bitpool(st, bytes);
            assert(most == 2 || sbc_frame_bytes(st, most) <= bytes);
            assert(sbc_frame_bytes(st, most + 1) > bytes || most == usable);
        }
        // Whatever the sink sends: the encoder returns, the frame fits the buffer, the C6 command and the sink's MTU.
        bool used[256] = {};
        for (const uint16_t mtu : mtus) {
            st.media_mtu = mtu;
            for (int lo = 0; lo < 256; ++lo)
                for (const uint8_t hi : maxima) {
                    st.min_bitpool = static_cast<uint8_t>(lo);
                    st.max_bitpool = hi;
                    const int longest = sbc_frame_bytes(st, sbc_bitpool(st, 14));
                    const int frames = sbc_frames_per_packet(st, longest, 15);
                    assert(frames >= 1 && frames <= 15);
                    assert(mtu < 48 || 13 + frames * longest <= mtu);
                    assert(frames == 15 || 13 + (frames + 1) * longest > mtu);  // and no packet shorter than needed
                    for (const int want : {8, 14}) {
                        const int bitpool = sbc_bitpool(st, want);
                        const int bytes = sbc_frame_bytes(st, bitpool);
                        assert(bitpool >= 2 && bytes <= longest && 3 + 4 * bytes <= 250);
                        assert(bitpool <= usable && bitpool <= std::max(2, std::max<int>(lo, std::min<int>(want, hi))));
                        if (bitpool < lo) assert(lo > usable || sbc_frame_bytes(st, lo) > std::min(61, mtu - 13));
                        used[bitpool] = true;
                    }
                }
        }
        for (int bitpool = 0; bitpool < 256; ++bitpool)
            if (used[bitpool]) assert(encode(st, bitpool) <= 64);
    }
    // An ordinary headset gets what it got before: joint stereo at bitpool 8 to 14, 15 frames in 628 of 672 bytes.
    br_a2dp_stream_t st = br_a2dp_stream_t();
    st.mode = 3; st.blocks = 16; st.subbands = 8; st.min_bitpool = 2; st.max_bitpool = 20; st.media_mtu = 672;
    assert(sbc_bitpool(st, 8) == 8 && sbc_bitpool(st, 14) == 14 && sbc_frame_bytes(st, 14) == 41);
    assert(sbc_frames_per_packet(st, 41, 15) == 15 && sbc_frames_per_packet(st, 41, 4) == 4);
    // A smaller MTU gets fewer frames, dual channel a smaller bitpool (14 would need 68 bytes).
    st.media_mtu = 512;
    assert(sbc_frames_per_packet(st, 41, 15) == 12);
    st.mode = 1;
    assert(sbc_bitpool(st, 14) == 12 && sbc_frame_bytes(st, 12) == 60);
    std::printf("A2DP SBC limits: PASS (%d configurations and bitpools encoded)\n", encoded);
}
