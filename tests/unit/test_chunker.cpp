#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/crypto.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;

constexpr std::size_t kKiB = 1024;
using testing::test_keys;

constexpr ChunkParams kSmall{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
constexpr std::string_view kInvalid = "the chunk size bounds are invalid";

/// Sizes of the chunks `chunker` splits all of `data` into.
std::vector<std::size_t> chunk_sizes(const Chunker& chunker, ByteView data) {
  std::vector<std::size_t> sizes;
  while (!data.empty()) {
    const std::size_t size = chunker.cut(data);
    sizes.push_back(size);
    data = data.subspan(size);
  }
  return sizes;
}

std::unordered_set<ChunkId, ChunkIdHash> chunk_ids(const VaultKeys& keys, const Chunker& chunker, ByteView data) {
  std::unordered_set<ChunkId, ChunkIdHash> ids;
  while (!data.empty()) {
    const std::size_t size = chunker.cut(data);
    ids.insert(keys.chunk_id(data.first(size)));
    data = data.subspan(size);
  }
  return ids;
}

void expect_within_bounds(const std::vector<std::size_t>& sizes, const ChunkParams& params) {
  ASSERT_FALSE(sizes.empty());
  for (std::size_t i = 0; i + 1 < sizes.size(); ++i) {
    EXPECT_GE(sizes[i], params.min_size) << "chunk " << i;
    EXPECT_LE(sizes[i], params.max_size) << "chunk " << i;
  }
  EXPECT_GE(sizes.back(), 1U);
  EXPECT_LE(sizes.back(), params.max_size);
}

std::string validation_error(ChunkParams params) {
  return error_of<IntegrityError>([&] { params.validate(); });
}

TEST(ChunkParams, DefaultsAreValid) {
  const ChunkParams params = ChunkParams::defaults();
  EXPECT_NO_THROW(params.validate());
  EXPECT_EQ(params, (ChunkParams{.min_size = 256 * 1024, .avg_size = 1024 * 1024, .max_size = 4 * 1024 * 1024}));
}

TEST(ChunkParams, AcceptsTheExtremeBounds) {
  EXPECT_NO_THROW((ChunkParams{.min_size = 64, .avg_size = 128, .max_size = 129}).validate());
  EXPECT_NO_THROW((ChunkParams{.min_size = 64, .avg_size = 1024, .max_size = 64 * 1024 * 1024}).validate());
}

TEST(ChunkParams, RejectsMinBelow64) {
  EXPECT_EQ(validation_error({.min_size = 63, .avg_size = 128, .max_size = 256}), kInvalid);
}

TEST(ChunkParams, RejectsMinNotBelowAvg) {
  EXPECT_EQ(validation_error({.min_size = 4096, .avg_size = 4096, .max_size = 16384}), kInvalid);
}

TEST(ChunkParams, RejectsAvgNotBelowMax) {
  EXPECT_EQ(validation_error({.min_size = 1024, .avg_size = 4096, .max_size = 4096}), kInvalid);
}

TEST(ChunkParams, RejectsMaxAbove64MiB) {
  EXPECT_EQ(validation_error({.min_size = 1024, .avg_size = 4096, .max_size = 64 * 1024 * 1024 + 1}), kInvalid);
}

TEST(ChunkParams, RejectsAnAvgThatIsNotAPowerOfTwo) {
  EXPECT_EQ(validation_error({.min_size = 1024, .avg_size = 4095, .max_size = 16384}), kInvalid);
}

TEST(ChunkParams, RejectsAllZero) {
  EXPECT_EQ(validation_error({}), kInvalid);
}

TEST(Chunker, ConstructorRejectsInvalidParams) {
  const VaultKeys keys = test_keys();
  EXPECT_EQ(error_of<IntegrityError>([&] {
              [[maybe_unused]] const Chunker chunker(keys.gear(),
                                                     {.min_size = 1024, .avg_size = 3000, .max_size = 16384});
            }),
            kInvalid);
}

TEST(Chunker, KeepsItsParams) {
  const VaultKeys keys = test_keys();
  EXPECT_EQ(Chunker(keys.gear(), kSmall).params(), kSmall);
}

TEST(Chunker, ReturnsZeroForEmptyData) {
  const VaultKeys keys = test_keys();
  EXPECT_EQ(Chunker(keys.gear(), kSmall).cut({}), 0U);
}

TEST(Chunker, ReturnsTheWholeInputWhenShorterThanMin) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  EXPECT_EQ(chunker.cut(testing::random_bytes(1, 1)), 1U);
  EXPECT_EQ(chunker.cut(testing::random_bytes(kSmall.min_size - 1, 1)), kSmall.min_size - 1);
  EXPECT_EQ(chunker.cut(testing::random_bytes(kSmall.min_size, 1)), kSmall.min_size);
}

TEST(Chunker, CutsStayWithinBoundsOnRandomData) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  const Bytes data = testing::random_bytes(1 << 20, 2);
  const std::vector<std::size_t> sizes = chunk_sizes(chunker, data);
  expect_within_bounds(sizes, kSmall);
  std::size_t total = 0;
  for (const std::size_t size : sizes) {
    total += size;
  }
  EXPECT_EQ(total, data.size());
}

TEST(Chunker, NeverCutsMoreThanMaxFromALongBuffer) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  const Bytes data = testing::random_bytes(1 << 20, 3);
  for (std::size_t offset = 0; offset < 64; ++offset) {
    const std::size_t size = chunker.cut(ByteView(data).subspan(offset));
    EXPECT_GE(size, kSmall.min_size);
    EXPECT_LE(size, kSmall.max_size);
  }
}

TEST(Chunker, MeanSizeIsWithinAFactorOfTwoOfAvg) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  const Bytes data = testing::random_bytes(4 << 20, 4);
  const std::vector<std::size_t> sizes = chunk_sizes(chunker, data);
  const double mean = static_cast<double>(data.size()) / static_cast<double>(sizes.size());
  EXPECT_GE(mean, kSmall.avg_size / 2.0);
  EXPECT_LE(mean, kSmall.avg_size * 2.0);
}

TEST(Chunker, IsDeterministicForTheSameKeyAndData) {
  const Bytes data = testing::random_bytes(256 * kKiB, 5);
  const VaultKeys first = test_keys();
  const VaultKeys second = test_keys();
  EXPECT_EQ(chunk_sizes(Chunker(first.gear(), kSmall), data), chunk_sizes(Chunker(second.gear(), kSmall), data));
}

TEST(Chunker, DifferentKeysCutDifferently) {
  const Bytes data = testing::random_bytes(256 * kKiB, 5);
  const VaultKeys first = test_keys("first");
  const VaultKeys second = test_keys("second");
  EXPECT_NE(chunk_sizes(Chunker(first.gear(), kSmall), data), chunk_sizes(Chunker(second.gear(), kSmall), data));
}

TEST(Chunker, AnInsertionNearTheStartKeepsMostLaterChunks) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  const Bytes original = testing::random_bytes(1 << 20, 6);
  Bytes edited = original;
  const Bytes inserted{0xde, 0xad, 0xbe, 0xef, 0x42};
  edited.insert(edited.begin() + 100, inserted.begin(), inserted.end());

  const auto before = chunk_ids(keys, chunker, original);
  const auto after = chunk_ids(keys, chunker, edited);
  std::size_t kept = 0;
  for (const ChunkId& id : before) {
    kept += after.contains(id) ? 1U : 0U;
  }
  ASSERT_GE(before.size(), 100U);
  EXPECT_GE(kept, before.size() - 3);
}

TEST(Chunker, AllZeroDataStaysWithinBounds) {
  const VaultKeys keys = test_keys();
  const Chunker chunker(keys.gear(), kSmall);
  const Bytes zeros(256 * kKiB + 7, 0);
  expect_within_bounds(chunk_sizes(chunker, zeros), kSmall);
}

}  // namespace
}  // namespace tgvault
