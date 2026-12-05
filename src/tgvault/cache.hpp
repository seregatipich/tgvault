#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/fd.hpp>

namespace tgvault {

/// The newest root of a vault that this computer has seen: its generation and the Telegram
/// file_unique_id of the root document of that generation.
struct RootMark {
  std::uint64_t generation = 0;
  std::string file_unique_id;

  bool operator==(const RootMark&) const = default;
};

/// Local cache of one chat's catalog documents, its writer lock and root marks.
///
/// Root and segment documents are kept as downloaded, still encrypted, under their Telegram
/// file_unique_id, which changes whenever the content does. A command whose root did not change
/// since the last run therefore makes a single getChat call and reads the catalog from disk.
/// Damaged entries fail authentication and are fetched again. All methods except lock_writer()
/// are best effort: a cache that cannot be written only costs speed, and a lost mark only the
/// rollback check it enables.
class CatalogCache {
 public:
  /// @param dir Directory of this vault's cache; created with mode 0700 on first use.
  explicit CatalogCache(std::filesystem::path dir) : dir_(std::move(dir)) {}

  [[nodiscard]] std::optional<Bytes> load(std::string_view file_unique_id) const;
  void store(std::string_view file_unique_id, ByteView data) const noexcept;
  /// Deletes every cached document except `keep`; keeps the lock and the marks.
  void retain(const std::vector<std::string>& keep) const noexcept;

  /// The newest root of the vault `vault_id` (lowercase hex) recorded by store_mark(), if any.
  [[nodiscard]] std::optional<RootMark> load_mark(std::string_view vault_id) const;
  /// Records `mark` as the newest root of the vault `vault_id` (lowercase hex), unless a mark of
  /// a higher generation is recorded already: marks only move forward.
  void store_mark(std::string_view vault_id, const RootMark& mark) const noexcept;

  /// Takes the vault's writer lock (flock), held until the descriptor is closed.
  /// Throws VaultError when another process holds it or the cache cannot be created.
  [[nodiscard]] UniqueFd lock_writer() const;

  [[nodiscard]] const std::filesystem::path& dir() const noexcept { return dir_; }

 private:
  /// The path of a file named `id` + `suffix`, unless `id` could escape the directory.
  [[nodiscard]] std::optional<std::filesystem::path> path_of(std::string_view id, std::string_view suffix) const;
  /// Replaces the file at `path` with `data` atomically (temporary file and rename).
  void write_atomically(const std::filesystem::path& path, ByteView data) const noexcept;
  [[nodiscard]] bool ensure_dir() const noexcept;

  std::filesystem::path dir_;
};

}  // namespace tgvault
