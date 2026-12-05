#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/fd.hpp>

namespace tgvault {

/// Local cache of one vault's catalog documents, and its writer lock.
///
/// Root and segment documents are kept as downloaded, still encrypted, under their Telegram
/// file_unique_id, which changes whenever the content does. A command whose root did not change
/// since the last run therefore makes a single getChat call and reads the catalog from disk.
/// Damaged entries fail authentication and are fetched again. All methods except lock_writer()
/// are best effort: a cache that cannot be written only costs speed.
class CatalogCache {
 public:
  /// @param dir Directory of this vault's cache; created with mode 0700 on first use.
  explicit CatalogCache(std::filesystem::path dir) : dir_(std::move(dir)) {}

  [[nodiscard]] std::optional<Bytes> load(std::string_view file_unique_id) const;
  void store(std::string_view file_unique_id, ByteView data) const noexcept;
  /// Deletes every cached document except `keep`.
  void retain(const std::vector<std::string>& keep) const noexcept;

  /// Takes the vault's writer lock (flock), held until the descriptor is closed.
  /// Throws VaultError when another process holds it or the cache cannot be created.
  [[nodiscard]] UniqueFd lock_writer() const;

  [[nodiscard]] const std::filesystem::path& dir() const noexcept { return dir_; }

 private:
  [[nodiscard]] std::optional<std::filesystem::path> entry(std::string_view file_unique_id) const;
  [[nodiscard]] bool ensure_dir() const noexcept;

  std::filesystem::path dir_;
};

}  // namespace tgvault
