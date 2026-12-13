#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/crypto.hpp>

namespace tgvault {

/// The documents tgvault stores. Every one is sealed with VaultKeys::seal(), the two-layer
/// cascade, so `sealed(x)` below is nonce | ChaCha20-Poly1305(nonce | AES-256-GCM(x) | tag) | tag:
///
///   pack    = "TGVP" 3 | blob | blob | ...
///   blob    = sealed(zstd(chunk) or chunk)
///             AAD = "TGVB" 3 | flags | raw size (u32 LE) | chunk id
///   segment = "TGVI" 3 | sealed(payload of a catalog stream fragment)
///             AAD = "TGVI" 3 | vault id | sequence number (u64 LE)
///   root    = "TGVR" 3 | scrypt log2(N) | salt | sealed(payload of the root body)
///             AAD = the 22-byte clear header
///   payload = 0 | data, or 1 | uvarint size | zstd(data)
///
/// Blobs hold the files' content; segments and the root hold the catalog, which says what files
/// there are and which chunks make each of them. Both layers authenticate the same AAD, which binds
/// a blob to its chunk id and a segment to its vault and position, so a blob or segment moved,
/// swapped or copied from another vault fails authentication. Version 2 had only the AES-256-GCM
/// layer and is not readable.
inline constexpr std::uint8_t kFormatVersion = 3;
inline constexpr std::array<std::uint8_t, 5> kPackHeader{'T', 'G', 'V', 'P', kFormatVersion};
inline constexpr std::string_view kRootFileName = "tgvault-root.bin";
/// Largest plaintext fragment of the catalog stream per segment. zstd's worst case adds well
/// under 1 %, so a sealed segment stays below the 20 MiB download limit.
inline constexpr std::size_t kSegmentFragmentSize = std::size_t{16} << 20U;

inline constexpr std::size_t kVaultIdSize = 16;
using VaultId = std::array<std::uint8_t, kVaultIdSize>;

/// A sealed chunk, ready to be appended to a pack.
struct SealedBlob {
  ChunkId id{};
  std::uint32_t raw_size = 0;
  std::uint8_t flags = 0;
  Bytes data;
};

/// Compresses `chunk` with zstd at `zstd_level` (0 disables it) when that pays, then seals it.
[[nodiscard]] SealedBlob seal_blob(const VaultKeys& keys, const ChunkId& id, ByteView chunk, int zstd_level);

/// Authenticates, decrypts and decompresses the blob of chunk `id` stored at `loc`, and checks
/// that the plaintext hashes to `id`. Throws IntegrityError on any mismatch.
[[nodiscard]] Bytes open_blob(const VaultKeys& keys, const ChunkId& id, const BlobLoc& loc, ByteView sealed);

/// A catalog segment document referenced from the root.
struct SegmentRef {
  std::uint64_t seq = 0;
  std::int64_t message_id = 0;
  std::string file_id;
  std::string file_unique_id;
  std::uint64_t size = 0;

  bool operator==(const SegmentRef&) const = default;
};

/// Everything the pinned root document holds.
struct RootData {
  VaultId vault_id{};
  std::uint64_t generation = 0;  ///< Incremented by every commit.
  std::int64_t created = 0;
  ChunkParams chunk_params;
  std::uint64_t next_seq = 0;        ///< Sequence number of the next segment.
  std::vector<SegmentRef> segments;  ///< In stream order.
  Delta tail;                        ///< Newest changes, not yet flushed to a segment.
};

/// The clear part of a root: what is needed to derive the keys.
struct RootHeader {
  Salt salt{};
  std::uint8_t log_n = 0;
};

/// Throws IntegrityError when `root` is not a tgvault root of this format version.
[[nodiscard]] RootHeader read_root_header(ByteView root);
[[nodiscard]] Bytes seal_root(const VaultKeys& keys, const RootData& data);
/// Throws IntegrityError for a wrong passphrase or damaged data.
[[nodiscard]] RootData open_root(const VaultKeys& keys, ByteView root);

[[nodiscard]] Bytes seal_segment(const VaultKeys& keys, const VaultId& vault, std::uint64_t seq, ByteView fragment);
/// Returns the stream fragment; throws IntegrityError when the segment is not the one at `seq`.
[[nodiscard]] Bytes open_segment(const VaultKeys& keys, const VaultId& vault, std::uint64_t seq, ByteView segment);

/// Serializes a sequence of deltas into a catalog stream.
[[nodiscard]] Bytes write_stream(const std::vector<const Delta*>& deltas);
/// Applies every delta of a catalog stream to `state`.
void apply_stream(State& state, ByteView stream);

}  // namespace tgvault
