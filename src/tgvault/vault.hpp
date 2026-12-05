#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <tgvault/cache.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/crypto.hpp>
#include <tgvault/formats.hpp>
#include <tgvault/scan.hpp>
#include <tgvault/transport.hpp>

namespace tgvault {

/// Tuning of the transfer engine; nothing here is stored in the vault.
struct EngineOptions {
  std::uint64_t pack_size = std::uint64_t{20} << 20U;  ///< Largest pack document.
  unsigned uploads = 4;                                ///< Packs uploaded at once.
  unsigned downloads = 8;                              ///< Packs downloaded at once.
  unsigned threads = 0;  ///< Hashing, compression and encryption threads; 0 = one per CPU.
  int zstd_level = 3;    ///< 0 stores chunks uncompressed.
  /// Commit uploaded packs this often, so a failed upload resumes without sending them again;
  /// each checkpoint costs one root edit.
  std::size_t checkpoint_packs = 8;
};

/// Byte counters the CLI shows while a transfer runs; written by the engine's threads.
struct TransferProgress {
  std::atomic<std::uint64_t> total{0};    ///< Bytes of the files being stored or restored.
  std::atomic<std::uint64_t> done{0};     ///< Bytes of them processed so far.
  std::atomic<std::uint64_t> network{0};  ///< Bytes uploaded or downloaded so far.
};

/// What `put` did.
struct PutReport {
  std::size_t added = 0;
  std::size_t replaced = 0;
  std::size_t unchanged = 0;
  std::uint64_t total_bytes = 0;                              ///< Size of every file named, stored or unchanged.
  std::uint64_t uploaded_bytes = 0;                           ///< Bytes of pack documents sent.
  std::size_t packs = 0;                                      ///< Pack documents sent.
  std::vector<std::pair<std::string, std::string>> failures;  ///< Name and reason; nothing stored for them.
};

/// One file to restore.
struct GetTarget {
  const FileEntry* entry = nullptr;
  std::filesystem::path destination;
};

/// Names whose presence a commit re-checks against the newest catalog.
struct CommitChecks {
  std::vector<std::string> absent;   ///< Must not exist (put without --replace).
  std::vector<std::string> present;  ///< Must exist (rm).
};

/// An encrypted, deduplicated file store in one Telegram chat.
///
/// Files are cut into content-defined chunks; every chunk not yet stored is compressed,
/// sealed with AES-256-GCM and packed with others into documents of up to `pack_size`
/// bytes, which several threads upload at once. The catalog of chunks and files lives in the
/// pinned root document and in segment documents it references; every change is committed by
/// editing the root in place. The object is not thread-safe; its operations use threads inside.
class Vault {
 public:
  /// Settings fixed at creation.
  struct CreateOptions {
    std::uint8_t scrypt_log_n = VaultKeys::kDefaultLogN;
    ChunkParams chunk_params = ChunkParams::defaults();
  };

  /// Creates a vault: sends an empty root and pins it. Throws VaultError when the chat's latest
  /// pinned message already is a vault root.
  static std::unique_ptr<Vault> create(Transport& transport, std::string_view passphrase, const CreateOptions& create,
                                       const EngineOptions& options, const CatalogCache* cache, std::stop_token stop);

  /// Opens the vault whose root is the chat's pinned message. Throws VaultError when there is
  /// none, IntegrityError for a wrong passphrase or damaged catalog.
  static std::unique_ptr<Vault> open(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                     const CatalogCache* cache, std::stop_token stop);

  Vault(const Vault&) = delete;
  Vault(Vault&&) = delete;
  Vault& operator=(const Vault&) = delete;
  Vault& operator=(Vault&&) = delete;
  ~Vault() = default;

  [[nodiscard]] const State& state() const noexcept { return state_; }

  /// Stores files (see scan_paths). Unchanged files (same name, size and mtime) are skipped
  /// without reading them; a changed one needs `replace`, else nothing is uploaded and
  /// VaultError names it. Files that fail to read are reported, the rest are stored.
  PutReport put(std::vector<PutFile> files, bool replace, TransferProgress& progress, std::stop_token stop);

  /// Restores files; every destination is checked before anything is downloaded.
  void get(const std::vector<GetTarget>& targets, bool overwrite, TransferProgress& progress, std::stop_token stop);

  /// Removes files; a name ending in '/' removes everything under it. The packs stay in the
  /// chat (bots cannot delete messages older than 48 hours, and other files may share them).
  /// @return The names removed, in order.
  std::vector<std::string> remove(std::span<const std::string> names, std::stop_token stop);

  /// Commits `delta`: re-reads the root if another writer changed it (renumbering the delta's
  /// packs), checks `checks`, folds the delta into the root, and edits the root in place.
  /// `before_root_write` runs just before the edit is sent; after that point the outcome of a
  /// failure is unknown and the delta's packs must not be deleted.
  void commit(Delta delta, const CommitChecks& checks, std::stop_token stop,
              const std::function<void()>& before_root_write = {});

  /// Whether chunk `id` is stored; safe to call while a commit runs on another thread.
  [[nodiscard]] bool has_chunk(const ChunkId& id) const;

  [[nodiscard]] const VaultKeys& keys() const noexcept { return keys_; }
  [[nodiscard]] Transport& transport() const noexcept { return *transport_; }
  [[nodiscard]] const EngineOptions& options() const noexcept { return options_; }
  [[nodiscard]] const ChunkParams& chunk_params() const noexcept { return root_.chunk_params; }

 private:
  Vault(Transport& transport, VaultKeys keys, const EngineOptions& options, const CatalogCache* cache);

  /// Opens the vault from `root`, one copy of the pinned root document `pinned`. Throws
  /// IntegrityError when it is not a root, the passphrase is wrong or the catalog is damaged.
  static std::unique_ptr<Vault> open_copy(Transport& transport, std::string_view passphrase,
                                          const EngineOptions& options, const CatalogCache* cache,
                                          const Document& pinned, ByteView root, std::stop_token stop);

  void load(const Document& pinned, ByteView root_bytes, std::stop_token stop);
  void refresh(std::stop_token stop);
  /// Seals `stream` into segment documents appended to `root.segments`; deletes them on failure.
  std::vector<SegmentRef> write_segments(RootData& root, ByteView stream, std::stop_token stop);
  [[nodiscard]] std::size_t fragment_size() const;
  void check_options() const;

  Transport* transport_;
  VaultKeys keys_;
  EngineOptions options_;
  const CatalogCache* cache_;
  std::mutex commit_mutex_;
  mutable std::shared_mutex state_mutex_;  ///< Guards state_ against has_chunk() during commits.
  RootData root_;
  Document root_doc_;
  State state_;
};

}  // namespace tgvault
