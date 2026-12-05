#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/crypto.hpp>

namespace tgvault {

/// A pack: one document in the chat holding sealed blobs back to back.
struct PackRef {
  std::int64_t message_id = 0;
  std::string file_id;
  std::uint64_t size = 0;
  std::int64_t created = 0;  ///< Unix time of the upload.

  bool operator==(const PackRef&) const = default;
};

/// BlobLoc::flags bit: the blob holds zstd-compressed plaintext.
inline constexpr std::uint8_t kBlobCompressed = 1;

/// Where the sealed blob of a chunk lives.
struct BlobLoc {
  std::uint32_t pack = 0;  ///< Global pack number: the index in State::packs().
  std::uint64_t offset = 0;
  std::uint32_t stored_size = 0;  ///< Bytes of the sealed blob in the pack.
  std::uint32_t raw_size = 0;     ///< Bytes of the chunk's plaintext.
  std::uint8_t flags = 0;

  bool operator==(const BlobLoc&) const = default;
};

/// A stored file: metadata plus its content as an ordered list of chunk ids.
struct FileEntry {
  std::string name;
  std::uint64_t size = 0;
  std::int64_t mtime_ns = 0;  ///< Modification time, nanoseconds since the Unix epoch.
  std::uint32_t mode = 0;     ///< Permission bits (0777 mask).
  std::int64_t added = 0;     ///< Unix time the entry was stored.
  std::vector<ChunkId> chunks;

  bool operator==(const FileEntry&) const = default;
};

/// A change to the catalog: new packs and blobs, plus files added, replaced or removed.
///
/// Packs are numbered globally in upload order, so a delta records the number of its first pack;
/// its blobs use global numbers. The catalog is a stream of serialized deltas: segments hold the
/// older part, the pinned root holds the newest ("tail").
struct Delta {
  std::uint32_t first_pack = 0;
  std::vector<PackRef> packs;
  std::vector<std::pair<ChunkId, BlobLoc>> blobs;
  /// Name -> new entry, or std::nullopt for a removal.
  std::map<std::string, std::optional<FileEntry>, std::less<>> files;

  [[nodiscard]] bool empty() const noexcept;

  /// Appends `later`, a delta made on top of this one: packs and blobs are concatenated and
  /// file changes in `later` win. Throws IntegrityError if `later` does not start where this
  /// delta's packs end.
  void merge(Delta later);

  /// Renumbers the delta's packs to start at `new_first_pack`, after another writer added packs.
  void rebase(std::uint32_t new_first_pack);

  void write(Writer& out) const;
  /// Reads one delta written by write(); throws IntegrityError on malformed input.
  static Delta read(Reader& in);
};

/// Totals for `tgvault ls`.
struct CatalogStats {
  std::size_t files = 0;
  std::uint64_t file_bytes = 0;  ///< Sum of file sizes.
  std::size_t packs = 0;
  std::uint64_t stored_bytes = 0;  ///< Sum of pack sizes, i.e. what the chat holds.
};

/// The catalog in memory: packs, the chunk index and the files.
class State {
 public:
  using Files = std::map<std::string, FileEntry, std::less<>>;

  /// Throws IntegrityError unless `delta` can be applied: it must continue the pack numbering,
  /// keep every blob inside its pack, and give every added file chunks that are indexed (here
  /// or in the delta) and add up to its size.
  void check(const Delta& delta) const;

  /// Throws VaultError when a file that `delta` adds would also be a directory, or would lie
  /// under a file, once the delta's removals and additions are applied: no file system can hold
  /// "d/a" and "d/a/b" together. Not part of check(), so that catalogs stored before this rule
  /// still load.
  void check_names(const Delta& delta) const;

  /// Applies a delta after check(); nothing changes when it throws. A blob whose id is already
  /// indexed keeps its first location.
  void apply(const Delta& delta);

  /// Appends the whole catalog to `out` as one serialized delta from an empty state, as
  /// Delta::write would, for compaction.
  void write_snapshot(Writer& out) const;

  [[nodiscard]] const std::vector<PackRef>& packs() const noexcept { return packs_; }
  [[nodiscard]] const Files& files() const noexcept { return files_; }
  [[nodiscard]] std::size_t chunk_count() const noexcept { return chunks_.size(); }

  /// Location of a chunk, or nullptr when it is not stored.
  [[nodiscard]] const BlobLoc* find(const ChunkId& id) const;
  /// The file called `name`, or nullptr.
  [[nodiscard]] const FileEntry* file(std::string_view name) const;
  /// Files whose names start with `prefix`, in name order.
  [[nodiscard]] std::vector<const FileEntry*> files_under(std::string_view prefix) const;

  [[nodiscard]] CatalogStats stats() const;

 private:
  std::vector<PackRef> packs_;
  std::unordered_map<ChunkId, BlobLoc, ChunkIdHash> chunks_;
  Files files_;
};

/// Checks a name for the vault: a relative POSIX path of printable components, at most 4096
/// bytes, without empty, "." or ".." components. Throws VaultError naming the problem.
void validate_name(std::string_view name);

}  // namespace tgvault
