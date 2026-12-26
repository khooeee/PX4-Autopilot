/****************************************************************************
 *
 *   Copyright (c) 2026 PX4 Development Team. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 * 3. Neither the name PX4 nor the names of its contributors may be
 *    used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
 * THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 *
 ****************************************************************************/

/**
 * @file crsf_rc_fuzz_tests.cpp
 *
 * Feeds arbitrary data to the CRSF parser. Memory errors are found by AddressSanitizer,
 * which is enabled in fuzzing mode.
 */

#include <gtest/gtest.h>
#include <fuzztest/fuzztest.h>

#include "Crc8.hpp"
#include "CrsfParser.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <tuple>
#include <vector>

namespace
{

using Bytes = std::vector<uint8_t>;
using Segment = std::tuple<bool, uint8_t, Bytes>; // add framing, frame type, payload or raw data

constexpr uint8_t CRC_POLYNOMIAL = 0xD5;
constexpr uint8_t HEADER = 0xC8;

constexpr uint8_t TYPE_LINK_STATISTICS = 0x14;
constexpr uint8_t TYPE_RC_CHANNELS = 0x16;
constexpr uint8_t TYPE_LINK_STATISTICS_TX = 0x1D;
constexpr uint8_t TYPE_ELRS_STATUS = 0x2E;

constexpr size_t LINK_STATISTICS_PAYLOAD_SIZE = 10;
constexpr size_t RC_CHANNELS_PAYLOAD_SIZE = 22;
constexpr size_t MAX_PAYLOAD_SIZE = UINT8_MAX - 2; // that the length byte can describe, more than the parser accepts

constexpr size_t MAX_FRAME_SIZE = 64; // that the parser accepts
constexpr size_t MAX_READ_SIZE = 64; // that the driver passes to the parser at once

// The length and checksum are valid, since the fuzzer would rarely find the checksum
Bytes makeFrame(uint8_t type, const Bytes &payload)
{
	const uint8_t length = payload.size() + 2; // type, payload and checksum
	Bytes frame{HEADER, length, type};
	frame.insert(frame.end(), payload.begin(), payload.end());
	frame.push_back(Crc8Calc(frame.data() + 2, length - 1));
	return frame;
}

void checkPacket(const CrsfPacket_t &packet)
{
	switch (packet.message_type) {
	case CRSF_MESSAGE_TYPE_RC_CHANNELS:
		for (const float channel : packet.channel_data.channels) {
			ASSERT_GE(channel, 1000.f);
			ASSERT_LE(channel, 2000.f);
		}

		break;

	case CRSF_MESSAGE_TYPE_ELRS_STATUS:
		ASSERT_NE(memchr(packet.elrs_status.message, '\0', sizeof(packet.elrs_status.message)), nullptr);
		break;

	case CRSF_MESSAGE_TYPE_LINK_STATISTICS:
	case CRSF_MESSAGE_TYPE_LINK_STATISTICS_TX:
		break;

	default:
		FAIL() << "unknown message type " << packet.message_type;
	}
}

// Same as the driver: load the data in chunks, and take out all packets after each one
void parse(const Bytes &data, size_t chunk_size)
{
	CrsfParserStatistics_t statistics{};

	for (size_t start = 0; start < data.size(); start += chunk_size) {
		const size_t size = std::min(chunk_size, data.size() - start);
		ASSERT_TRUE(CrsfParser_LoadBuffer(data.data() + start, size)) << "the parser is stuck";

		CrsfPacket_t packet{};

		while (CrsfParser_TryParseCrsfPacket(&packet, &statistics)) {
			checkPacket(packet);
		}
	}
}

void ParsesAnyData(const std::vector<Segment> &segments, size_t chunk_size)
{
	Crc8Init(CRC_POLYNOMIAL);
	CrsfParser_Init();
	const uint32_t empty_queue_size = CrsfParser_FreeQueueSize();

	Bytes data;

	for (const auto &[add_framing, type, bytes] : segments) {
		const Bytes segment = add_framing ? makeFrame(type, bytes) : bytes;
		data.insert(data.end(), segment.begin(), segment.end());
	}

	parse(data, chunk_size);

	// Whatever came before, enough zeros complete a pending frame, and the parser must then decode a valid one.
	// CrsfParser_Init() only resets the queue, so this also clears the parser state for the next run.
	parse(Bytes(MAX_FRAME_SIZE), MAX_FRAME_SIZE);
	ASSERT_EQ(CrsfParser_FreeQueueSize(), empty_queue_size);

	const Bytes frame = makeFrame(TYPE_RC_CHANNELS, Bytes(RC_CHANNELS_PAYLOAD_SIZE));
	ASSERT_TRUE(CrsfParser_LoadBuffer(frame.data(), frame.size()));

	CrsfPacket_t packet{};
	CrsfParserStatistics_t statistics{};
	ASSERT_TRUE(CrsfParser_TryParseCrsfPacket(&packet, &statistics));
	ASSERT_EQ(packet.message_type, CRSF_MESSAGE_TYPE_RC_CHANNELS);
	ASSERT_EQ(CrsfParser_FreeQueueSize(), empty_queue_size);
}

auto AnyType()
{
	return fuzztest::OneOf(fuzztest::ElementOf<uint8_t>({TYPE_LINK_STATISTICS, TYPE_RC_CHANNELS, TYPE_LINK_STATISTICS_TX, TYPE_ELRS_STATUS}),
			       fuzztest::Arbitrary<uint8_t>());
}

// Frames with a fixed size are only decoded if the payload has exactly that size
auto AnyPayload()
{
	return fuzztest::OneOf(fuzztest::Arbitrary<Bytes>().WithSize(LINK_STATISTICS_PAYLOAD_SIZE),
			       fuzztest::Arbitrary<Bytes>().WithSize(RC_CHANNELS_PAYLOAD_SIZE),
			       fuzztest::Arbitrary<Bytes>().WithMaxSize(MAX_PAYLOAD_SIZE));
}

} // namespace

FUZZ_TEST(CrsfRcFuzzTest, ParsesAnyData)
.WithDomains(fuzztest::VectorOf(fuzztest::TupleOf(fuzztest::Arbitrary<bool>(), AnyType(), AnyPayload())),
	     fuzztest::InRange<size_t>(1, MAX_READ_SIZE));
