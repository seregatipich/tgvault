#include <algorithm>
#include <bit>

#include <tgvault/chunker.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::uint32_t kKiB = 1024;
constexpr std::uint32_t kMiB = 1024 * kKiB;
constexpr std::uint32_t kSmallestChunk = 64;
constexpr std::uint32_t kLargestChunk = 64 * kMiB;
/// Normalization level 2 of the FastCDC paper.
constexpr unsigned kNormalization = 2;

/// A mask of the top `bits` bits. The gear hash shifts left once per byte, so its top bits mix
/// the last 64 bytes while its low bits only see the last few.
constexpr std::uint64_t top_bits(unsigned bits) noexcept {
  return ~std::uint64_t{0} << (64U - bits);
}

ChunkParams checked(ChunkParams params) {
  params.validate();
  return params;
}

unsigned avg_bits(const ChunkParams& params) noexcept {
  return static_cast<unsigned>(std::countr_zero(params.avg_size));
}

}  // namespace

ChunkParams ChunkParams::defaults() noexcept {
  return {256 * kKiB, kMiB, 4 * kMiB};
}

void ChunkParams::validate() const {
  if (min_size < kSmallestChunk || min_size >= avg_size || avg_size >= max_size || max_size > kLargestChunk ||
      !std::has_single_bit(avg_size)) {
    throw IntegrityError("the chunk size bounds are invalid");
  }
}

Chunker::Chunker(const GearTable& gear, ChunkParams params)
    : gear_(&gear),
      params_(checked(params)),
      mask_small_(top_bits(avg_bits(params_) + kNormalization)),
      mask_large_(top_bits(avg_bits(params_) - kNormalization)) {}

std::size_t Chunker::cut(ByteView data) const noexcept {
  const std::size_t limit = std::min<std::size_t>(data.size(), params_.max_size);
  if (limit <= params_.min_size) {
    return limit;
  }
  const std::size_t normal = std::min<std::size_t>(limit, params_.avg_size);
  const GearTable& gear = *gear_;
  const std::uint8_t* bytes = data.data();
  std::uint64_t hash = 0;
  std::size_t i = params_.min_size;
  // The hot loops index with raw pointers: bounds are the loop limits, and a uint8_t always
  // indexes the 256-entry gear table.
  for (; i < normal; ++i) {
    hash = (hash << 1U) + gear[bytes[i]];  // NOLINT(*-pointer-arithmetic,*-constant-array-index)
    if ((hash & mask_small_) == 0) {
      return i + 1;
    }
  }
  for (; i < limit; ++i) {
    hash = (hash << 1U) + gear[bytes[i]];  // NOLINT(*-pointer-arithmetic,*-constant-array-index)
    if ((hash & mask_large_) == 0) {
      return i + 1;
    }
  }
  return limit;
}

}  // namespace tgvault
