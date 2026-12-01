#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace nano_qt
{
inline std::string bitcoin_burn_address (std::string_view network, std::span<uint8_t const, 32> public_key)
{
	std::string_view prefix;
	if (network == "mainnet")
	{
		prefix = "bc";
	}
	else if (network == "testnet4")
	{
		prefix = "tb";
	}
	else if (network == "regtest")
	{
		prefix = "bcrt";
	}
	else
	{
		return {};
	}

	// SegWit v0 Bech32. The account public key is the 32-byte witness program.
	constexpr std::string_view alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
	constexpr std::array<uint32_t, 5> generators{ 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 };
	uint32_t checksum = 1;
	auto feed = [&] (uint32_t value) {
		auto top = checksum >> 25;
		checksum = ((checksum & 0x1ffffff) << 5) ^ value;
		for (std::size_t i = 0; i < generators.size (); ++i)
		{
			if ((top >> i) & 1)
			{
				checksum ^= generators[i];
			}
		}
	};
	for (auto c : prefix)
	{
		feed (static_cast<uint32_t> (c) >> 5);
	}
	feed (0);
	for (auto c : prefix)
	{
		feed (static_cast<uint32_t> (c) & 31);
	}

	std::string address{ prefix };
	address += '1';
	auto append = [&] (uint32_t value) {
		feed (value);
		address += alphabet[value];
	};
	append (0); // Witness version
	uint32_t bits = 0;
	int remaining = 0;
	for (auto byte : public_key)
	{
		bits = (bits << 8) | byte;
		remaining += 8;
		while (remaining >= 5)
		{
			remaining -= 5;
			append ((bits >> remaining) & 31);
		}
	}
	if (remaining != 0)
	{
		append ((bits << (5 - remaining)) & 31);
	}

	for (int i = 0; i < 6; ++i)
	{
		feed (0);
	}
	checksum ^= 1; // Bech32 constant for witness version 0
	for (int shift = 25; shift >= 0; shift -= 5)
	{
		address += alphabet[(checksum >> shift) & 31];
	}
	return address;
}
}
