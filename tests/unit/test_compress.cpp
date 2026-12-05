#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/compress.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;

constexpr std::size_t kKiB = 1024;

constexpr int kLevel = 3;
constexpr std::string_view kDamaged = "a compressed chunk is damaged";

/// Text that zstd shrinks a lot.
Bytes compressible(std::size_t size) {
  const std::string_view phrase = "tgvault stores files in a Telegram chat; ";
  Bytes out;
  out.reserve(size);
  while (out.size() < size) {
    out.push_back(static_cast<std::uint8_t>(phrase[out.size() % phrase.size()]));
  }
  return out;
}

Bytes compressed(ByteView input, int level = kLevel) {
  Bytes out;
  EXPECT_TRUE(compress(input, level, out));
  return out;
}

std::string decompress_error(ByteView input, std::size_t expected_size) {
  return error_of<IntegrityError>([&] {
    Bytes out;
    decompress(input, expected_size, out);
  });
}

TEST(Compress, CompressibleDataShrinksAndRoundTrips) {
  const Bytes input = compressible(64 * kKiB);
  const Bytes packed = compressed(input);
  EXPECT_LT(packed.size(), input.size() / 10);
  Bytes unpacked;
  decompress(packed, input.size(), unpacked);
  EXPECT_EQ(unpacked, input);
}

TEST(Compress, RandomDataIsNotWorthIt) {
  Bytes out;
  EXPECT_FALSE(compress(testing::random_bytes(64 * kKiB, 1), kLevel, out));
}

TEST(Compress, EmptyAndTinyInputsAreNotWorthIt) {
  Bytes out;
  EXPECT_FALSE(compress({}, kLevel, out));
  EXPECT_FALSE(compress(Bytes{0x00}, kLevel, out));
}

TEST(Compress, LevelZeroRoundTrips) {
  const Bytes input = compressible(32 * kKiB);
  Bytes unpacked;
  decompress(compressed(input, 0), input.size(), unpacked);
  EXPECT_EQ(unpacked, input);
}

TEST(Compress, MaxLevelRoundTrips) {
  const Bytes input = compressible(32 * kKiB);
  Bytes unpacked;
  decompress(compressed(input, kMaxZstdLevel), input.size(), unpacked);
  EXPECT_EQ(unpacked, input);
}

TEST(Compress, ReplacesTheOutput) {
  const Bytes input = compressible(8 * kKiB);
  Bytes out(100000, 0xff);
  ASSERT_TRUE(compress(input, kLevel, out));
  Bytes unpacked{1, 2, 3};
  decompress(out, input.size(), unpacked);
  EXPECT_EQ(unpacked, input);
}

TEST(Decompress, RejectsASmallerExpectedSize) {
  const Bytes input = compressible(16 * kKiB);
  EXPECT_EQ(decompress_error(compressed(input), input.size() - 1), kDamaged);
}

TEST(Decompress, RejectsALargerExpectedSize) {
  const Bytes input = compressible(16 * kKiB);
  EXPECT_EQ(decompress_error(compressed(input), input.size() + 1), kDamaged);
}

TEST(Decompress, RejectsADamagedMagicNumber) {
  Bytes packed = compressed(compressible(16 * kKiB));
  packed.front() ^= 0x01U;
  EXPECT_EQ(decompress_error(packed, 16 * kKiB), kDamaged);
}

TEST(Decompress, RejectsATruncatedFrame) {
  const Bytes packed = compressed(compressible(16 * kKiB));
  EXPECT_EQ(decompress_error(ByteView(packed).first(packed.size() - 1), 16 * kKiB), kDamaged);
}

TEST(Decompress, RejectsGarbage) {
  EXPECT_EQ(decompress_error(testing::random_bytes(1000, 2), 1000), kDamaged);
  EXPECT_EQ(decompress_error({}, 10), kDamaged);
}

}  // namespace
}  // namespace tgvault
