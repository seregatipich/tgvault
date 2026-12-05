#pragma once

#include <cstddef>
#include <cstdint>

#include <tgvault/bytes.hpp>
#include <tgvault/crypto.hpp>

namespace tgvault {

/// Size bounds of content-defined chunks. They are fixed when a vault is created and stored in
/// its root: changing them would move every chunk boundary and defeat deduplication.
struct ChunkParams {
  std::uint32_t min_size = 0;
  std::uint32_t avg_size = 0;  ///< A power of two.
  std::uint32_t max_size = 0;

  /// 256 KiB / 1 MiB / 4 MiB: big enough to keep the catalog small, small enough to deduplicate
  /// edits inside large files and to pack well into 20 MiB documents.
  static ChunkParams defaults() noexcept;

  /// Throws IntegrityError unless 64 <= min < avg < max <= 64 MiB and avg is a power of two.
  void validate() const;

  bool operator==(const ChunkParams&) const = default;
};

/// FastCDC content-defined chunking (Xia et al., 2016) with normalized chunking.
///
/// A gear hash rolls over the bytes; a cut is made where its top bits are zero. Before the average
/// size the test uses two more bits than log2(avg), after it two fewer, which pulls chunk sizes
/// towards the average. The first `min_size` bytes of every chunk are skipped without hashing,
/// which is most of FastCDC's speed. An insertion or deletion only moves the boundaries next to
/// it, so the rest of an edited file keeps its chunk ids and is not uploaded again.
class Chunker {
 public:
  /// @param gear Keyed gear table from VaultKeys::gear(); it must outlive the chunker.
  /// @param params Validated chunk bounds.
  Chunker(const GearTable& gear, ChunkParams params);

  /// Length of the chunk that starts at `data[0]`.
  ///
  /// `data` must hold at least `max_size` bytes or everything up to the end of the stream.
  /// The result is in [1, min(data.size(), max_size)] for non-empty data, else 0.
  [[nodiscard]] std::size_t cut(ByteView data) const noexcept;

  [[nodiscard]] const ChunkParams& params() const noexcept { return params_; }

 private:
  const GearTable* gear_;
  ChunkParams params_;
  std::uint64_t mask_small_;  ///< Harder test, used below the average size.
  std::uint64_t mask_large_;  ///< Easier test, used above it.
};

}  // namespace tgvault
