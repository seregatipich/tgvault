#pragma once

#include <cstddef>

#include <tgvault/bytes.hpp>

namespace tgvault {

inline constexpr int kMaxZstdLevel = 19;

/// Compresses `input` with zstd at `level` (1..19) into `out` (replaced).
///
/// @return false, leaving `out` unspecified, when compression would save less than 1/32 of the
///         size; the caller then stores the input as it is. Already-compressed media (video,
///         JPEG, archives) is detected this way at zstd's speed and costs no extra space.
[[nodiscard]] bool compress(ByteView input, int level, Bytes& out);

/// Decompresses one zstd frame that must expand to exactly `expected_size` bytes into `out`.
/// Throws IntegrityError on corrupt data or a size mismatch.
void decompress(ByteView input, std::size_t expected_size, Bytes& out);

}  // namespace tgvault
