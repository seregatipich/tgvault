#pragma once

#include <algorithm>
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
#include <thread>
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

  /// `threads`, or one per CPU when it is 0.
  [[nodiscard]] unsigned worker_threads() const noexcept {
    return threads != 0 ? threads : std::max(1U, std::thread::hardware_concurrency());
  }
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
/// sealed with the AES-256-GCM and ChaCha20-Poly1305 cascade (VaultKeys::seal) and packed with others into documents of
/// up to `pack_size` bytes, which several threads upload at once. The catalog of chunks and files lives in the pinned
/// root document and in segment documents it references; every change is committed by editing the root in place. The
/// object is not thread-safe; its operations use threads inside.
///
/// Every commit increments the root's generation, and a vault never goes back: a pinned root
/// older than one already seen (by this object, or by this computer per the cache's root mark)
/// is read again for a moment, since Telegram may serve a stale pinned message just after an
/// edit, and then refused. The Bot API cannot edit a message conditionally, so two writers in
/// different places can still commit on top of the same root; the later edit wins, and the
/// loss shows as two roots of one generation, which this object reports when it sees it.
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
  /// none or it is older than the cache's root mark, IntegrityError for a wrong passphrase or
  /// damaged catalog. Records the root as the cache's mark.
  static std::unique_ptr<Vault> open(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                     const CatalogCache* cache, std::stop_token stop);

  Vault(const Vault&) = delete;
  Vault(Vault&&) = delete;
  Vault& operator=(const Vault&) = delete;
  Vault& operator=(Vault&&) = delete;
  ~Vault() = default;

  [[nodiscard]] const State& state() const noexcept { return state_; }

  /// A problem `open` found that did not stop it, for the user to see; empty when there is none.
  /// Set when the root of the cache mark's generation was replaced by another root of that
  /// generation: two writers committed at the same time and one change was lost.
  [[nodiscard]] const std::string& warning() const noexcept { return warning_; }

  /// Stores files (see scan_paths). Unchanged files (same name, size and mtime) are skipped
  /// without reading them; a changed one needs `replace`, else nothing is uploaded and
  /// VaultError names it. Files that fail to read are reported, the rest are stored.
  PutReport put(std::vector<PutFile> files, bool replace, TransferProgress& progress, std::stop_token stop);

  /// Restores files. Before anything is created or downloaded, every destination is checked:
  /// none may be a directory, exist without `overwrite`, or lie under another one.
  void get(const std::vector<GetTarget>& targets, bool overwrite, TransferProgress& progress, std::stop_token stop);

  /// Removes files; a name ending in '/' removes everything under it. The packs stay in the
  /// chat (bots cannot delete messages older than 48 hours, and other files may share them).
  /// @return The names removed, in order.
  std::vector<std::string> remove(std::span<const std::string> names, std::stop_token stop);

  /// Commits `delta`: re-reads the root if another writer changed it (renumbering the delta's
  /// packs), checks `checks`, folds the delta into the root, and edits the root in place.
  /// `before_root_write` runs just before the edit is sent; after that point the outcome of a
  /// failure is unknown and the delta's packs must not be deleted. Throws VaultError, changing
  /// nothing, when the pinned root is older than this object's, or is another root of the same
  /// generation (a concurrent writer's commit replaced one of this object's or one it read).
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

  /// A root document and what it holds.
  struct PinnedRoot {
    Document doc;
    RootData data;
  };

  /// A vault with the keys of `root`, a root document; throws IntegrityError when it is none.
  static std::unique_ptr<Vault> unlock(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                       const CatalogCache* cache, ByteView root);
  /// Downloads (or reads from the cache) and opens the root document `doc`.
  [[nodiscard]] RootData read_root(const Document& doc, std::stop_token stop) const;
  /// Loads the segments of `root`, then makes it this vault's root and catalog.
  void install(PinnedRoot root, std::stop_token stop);
  /// Brings the root up to the chat's pinned one; see commit() for the errors.
  void refresh(std::stop_token stop);
  /// Records the current root as the cache's root mark.
  void record_mark() const;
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
  std::string warning_;
};

}  // namespace tgvault
