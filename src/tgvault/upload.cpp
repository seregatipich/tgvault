// Vault::put: the upload pipeline.
//
//   readers --chunks--> workers --blobs--> packer --packs--> uploaders --> checkpoint commits
//
// Readers cut files into content-defined chunks. Workers hash each chunk, skip chunks the vault
// or this run already has (deduplication), and compress and seal the rest. The packer appends
// sealed blobs to the current pack and hands full packs to the uploaders, which send several at
// once. The calling thread commits uploaded packs every `checkpoint_packs`, so a failed or
// interrupted run leaves them in the catalog and the next run skips their chunks. Bounded
// queues between the stages keep memory at about (uploads + 2) packs plus two chunks per worker.

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <thread>
#include <unordered_set>

#include <tgvault/concurrency.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>
#include <tgvault/vault.hpp>

namespace tgvault {

namespace {

constexpr std::size_t kReadBlock = std::size_t{8} << 20U;
constexpr unsigned kMaxReaders = 4;
constexpr std::size_t kPackNameBytes = 8;
constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
constexpr std::uint32_t kPermissionBits = 07777;

/// A problem with one source file; the others are still stored.
class SourceError : public VaultError {
 public:
  using VaultError::VaultError;
};

/// A file being read; `ids` is filled by the workers in file order.
struct Source {
  const PutFile* file = nullptr;
  std::mutex mutex;
  std::vector<ChunkId> ids;
  std::string failure;
  std::uint64_t size = 0;
  std::int64_t mtime_ns = 0;
  std::uint32_t mode = 0;
};

struct ChunkJob {
  Source* source = nullptr;
  std::size_t index = 0;
  Bytes data;
};

struct BlobRecord {
  ChunkId id{};
  std::uint64_t offset = 0;
  std::uint32_t stored_size = 0;
  std::uint32_t raw_size = 0;
  std::uint8_t flags = 0;
};

struct PackJob {
  Bytes data;
  std::vector<BlobRecord> blobs;
};

struct UploadedPack {
  PackRef ref;
  std::vector<BlobRecord> blobs;
};

std::int64_t unix_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::int64_t mtime_of(const struct stat& info) {
  return static_cast<std::int64_t>(info.st_mtim.tv_sec) * kNanosPerSecond + info.st_mtim.tv_nsec;
}

std::string changed(const std::filesystem::path& path) {
  return path.string() + " changed while it was being read; it was not stored";
}

/// Opens a file to store and records its size, mtime and mode in `source`. A file whose size
/// differs from the scan changed since then: it fails before anything is read.
UniqueFd open_source(Source& source) {
  const std::filesystem::path& path = source.file->path;
  UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));  // NOLINT(*-vararg)
  struct stat info {};
  if (!fd.valid() || ::fstat(fd.get(), &info) != 0) {
    throw SourceError(errno_message("cannot open " + path.string()));
  }
  if (!S_ISREG(info.st_mode)) {
    throw SourceError(path.string() + " is no longer a regular file");
  }
  source.size = static_cast<std::uint64_t>(info.st_size);
  if (source.size != source.file->size) {
    throw SourceError(changed(path));
  }
  source.mtime_ns = mtime_of(info);
  source.mode = static_cast<std::uint32_t>(info.st_mode) & kPermissionBits;
  ::posix_fadvise(fd.get(), 0, 0, POSIX_FADV_SEQUENTIAL);
  return fd;
}

PackJob empty_pack(std::uint64_t capacity) {
  PackJob pack;
  pack.data.reserve(static_cast<std::size_t>(capacity));
  pack.data.assign(kPackHeader.begin(), kPackHeader.end());
  return pack;
}

/// The packs as a delta whose first pack gets number `first_pack`.
Delta delta_of(std::uint32_t first_pack, const std::vector<UploadedPack>& packs) {
  Delta delta;
  delta.first_pack = first_pack;
  for (std::size_t i = 0; i < packs.size(); ++i) {
    delta.packs.push_back(packs[i].ref);
    for (const BlobRecord& blob : packs[i].blobs) {
      delta.blobs.emplace_back(blob.id, BlobLoc{static_cast<std::uint32_t>(first_pack + i), blob.offset,
                                                blob.stored_size, blob.raw_size, blob.flags});
    }
  }
  return delta;
}

void delete_packs(Transport& transport, const std::vector<UploadedPack>& packs) noexcept {
  std::vector<std::int64_t> ids;
  ids.reserve(packs.size());
  for (const UploadedPack& pack : packs) {
    ids.push_back(pack.ref.message_id);
  }
  if (ids.empty()) {
    return;
  }
  try {
    transport.delete_messages(ids, {});
  } catch (...) {  // NOLINT(bugprone-empty-catch): cleanup must never hide the original error
  }
}

/// One run of the pipeline over a set of sources.
class Uploader {
 public:
  Uploader(Vault& vault, std::vector<Source>& sources, TransferProgress& progress, std::stop_token stop)
      : vault_(vault),
        sources_(sources),
        progress_(progress),
        stop_(stop),
        latch_(std::move(stop)),
        chunker_(vault.keys().gear(), vault.chunk_params()),
        workers_(vault.options().worker_threads()),
        readers_(static_cast<unsigned>(std::min<std::size_t>(kMaxReaders, sources.size()))),
        uploaders_(std::max(1U, vault.options().uploads)),
        chunks_(std::size_t{2} * workers_),
        packs_(1),
        current_(empty_pack(vault.options().pack_size)),
        on_stop_(latch_.token(), Wake{this}) {}

  /// Runs the pipeline to the end and returns the uploaded packs not committed yet. On failure,
  /// deletes the packs that no commit attempt covered and rethrows.
  std::vector<UploadedPack> run() {
    readers_left_ = readers_;
    workers_left_ = workers_;
    uploaders_left_ = uploaders_;
    {
      std::vector<std::jthread> threads;
      for (unsigned i = 0; i < readers_; ++i) {
        threads.emplace_back([this] { stage([this] { read_sources(); }, readers_left_, [this] { chunks_.close(); }); });
      }
      for (unsigned i = 0; i < workers_; ++i) {
        threads.emplace_back([this] { stage([this] { work(); }, workers_left_, [this] { finish_packing(); }); });
      }
      for (unsigned i = 0; i < uploaders_; ++i) {
        threads.emplace_back([this] { stage([this] { upload(); }, uploaders_left_, [this] { finish_uploads(); }); });
      }
      latch_.guard([this] { checkpoints(); });
    }
    try {
      latch_.rethrow();
    } catch (...) {
      delete_packs(vault_.transport(), pending_);
      throw;
    }
    return std::move(pending_);
  }

  [[nodiscard]] std::size_t packs_sent() const noexcept { return packs_sent_; }
  [[nodiscard]] std::uint64_t bytes_sent() const noexcept { return bytes_sent_; }

 private:
  /// Closes the queues and wakes the checkpoint loop when the run stops.
  struct Wake {
    Uploader* self;
    void operator()() const {
      self->chunks_.close();
      self->packs_.close();
      { const std::scoped_lock lock(self->results_mutex_); }
      self->results_changed_.notify_all();
    }
  };

  /// Runs one thread of a stage; the last thread to leave runs `last`.
  template <class Body, class Last>
  void stage(Body body, std::atomic<unsigned>& left, Last last) {
    latch_.guard(body);
    if (--left == 0) {
      latch_.guard(last);
    }
  }

  void read_sources() {
    for (std::size_t i = next_source_++; i < sources_.size() && !latch_.stopped(); i = next_source_++) {
      Source& source = sources_[i];
      try {
        read_source(source);
      } catch (const SourceError& error) {
        const std::scoped_lock lock(source.mutex);
        source.failure = error.what();
      }
    }
  }

  void read_source(Source& source) {
    const std::filesystem::path& path = source.file->path;
    const UniqueFd fd = open_source(source);
    const std::size_t lookahead = chunker_.params().max_size;
    Bytes buffer(kReadBlock + lookahead);
    std::size_t begin = 0;
    std::size_t end = 0;
    std::uint64_t total = 0;
    std::size_t index = 0;
    bool eof = false;
    while (!latch_.stopped()) {
      if (!eof && end - begin < lookahead) {
        std::memmove(buffer.data(), MutableByteView(buffer).subspan(begin).data(), end - begin);
        end -= begin;
        begin = 0;
        while (!eof && end < buffer.size()) {
          const ssize_t n = ::read(fd.get(), MutableByteView(buffer).subspan(end).data(), buffer.size() - end);
          if (n < 0 && errno == EINTR) {
            continue;
          }
          if (n < 0) {
            throw SourceError(errno_message("cannot read " + path.string()));
          }
          eof = n == 0;
          end += static_cast<std::size_t>(n);
          total += static_cast<std::uint64_t>(n);
        }
      }
      if (begin == end) {
        break;
      }
      const ByteView rest = ByteView(buffer).subspan(begin, end - begin);
      const std::size_t cut = chunker_.cut(rest);
      Bytes chunk(rest.begin(), rest.begin() + static_cast<std::ptrdiff_t>(cut));
      begin += cut;
      {
        const std::scoped_lock lock(source.mutex);
        source.ids.emplace_back();
      }
      if (!chunks_.push(ChunkJob{&source, index++, std::move(chunk)})) {
        return;
      }
    }
    struct stat after {};
    if (!latch_.stopped() &&
        (::fstat(fd.get(), &after) != 0 || total != source.size ||
         static_cast<std::uint64_t>(after.st_size) != source.size || mtime_of(after) != source.mtime_ns)) {
      throw SourceError(changed(path));
    }
  }

  void work() {
    const VaultKeys& keys = vault_.keys();
    const int level = vault_.options().zstd_level;
    while (std::optional<ChunkJob> job = chunks_.pop()) {
      if (latch_.stopped()) {
        return;
      }
      const ChunkId id = keys.chunk_id(job->data);
      {
        const std::scoped_lock lock(job->source->mutex);
        job->source->ids[job->index] = id;
      }
      progress_.done += job->data.size();
      if (vault_.has_chunk(id) || !claim(id)) {
        continue;
      }
      add_blob(seal_blob(keys, id, job->data, level));
    }
  }

  bool claim(const ChunkId& id) {
    const std::scoped_lock lock(claims_mutex_);
    return claimed_.insert(id).second;
  }

  void add_blob(SealedBlob blob) {
    const std::scoped_lock lock(pack_mutex_);
    if (!current_.blobs.empty() && current_.data.size() + blob.data.size() > vault_.options().pack_size) {
      if (!packs_.push(std::exchange(current_, empty_pack(vault_.options().pack_size)))) {
        return;
      }
    }
    current_.blobs.push_back(
        {blob.id, current_.data.size(), static_cast<std::uint32_t>(blob.data.size()), blob.raw_size, blob.flags});
    current_.data.insert(current_.data.end(), blob.data.begin(), blob.data.end());
  }

  void finish_packing() {
    if (!latch_.stopped()) {
      const std::scoped_lock lock(pack_mutex_);
      if (!current_.blobs.empty()) {
        packs_.push(std::exchange(current_, empty_pack(0)));
      }
    }
    packs_.close();
  }

  void upload() {
    Transport& transport = vault_.transport();
    while (std::optional<PackJob> pack = packs_.pop()) {
      if (latch_.stopped()) {
        return;
      }
      std::array<std::uint8_t, kPackNameBytes> name{};
      random_bytes(name);
      const Document doc = transport.send_document(to_hex(name) + ".bin", pack->data, {}, latch_.token());
      progress_.network += doc.size;
      {
        const std::scoped_lock lock(results_mutex_);
        pending_.push_back({{doc.message_id, doc.file_id, doc.size, unix_now()}, std::move(pack->blobs)});
        ++packs_sent_;
        bytes_sent_ += doc.size;
      }
      results_changed_.notify_all();
    }
  }

  void finish_uploads() {
    {
      const std::scoped_lock lock(results_mutex_);
      uploads_done_ = true;
    }
    results_changed_.notify_all();
  }

  /// Commits every `checkpoint_packs` uploaded packs until the uploads are done.
  void checkpoints() {
    const std::size_t every = std::max<std::size_t>(1, vault_.options().checkpoint_packs);
    std::unique_lock lock(results_mutex_);
    while (true) {
      results_changed_.wait(lock, [&] { return uploads_done_ || pending_.size() >= every || latch_.stopped(); });
      if (latch_.stopped() || pending_.size() < every) {
        return;
      }
      const std::vector<UploadedPack> batch = std::exchange(pending_, {});
      lock.unlock();
      bool sent = false;
      try {
        vault_.commit(delta_of(static_cast<std::uint32_t>(vault_.state().packs().size()), batch), {}, stop_,
                      [&] { sent = true; });
      } catch (...) {
        if (!sent) {
          delete_packs(vault_.transport(), batch);
        }
        throw;
      }
      lock.lock();
    }
  }

  Vault& vault_;
  std::vector<Source>& sources_;
  TransferProgress& progress_;
  std::stop_token stop_;  ///< The caller's: checkpoint commits run to the end when only an upload failed.
  FailureLatch latch_;
  Chunker chunker_;
  unsigned workers_;
  unsigned readers_;
  unsigned uploaders_;
  std::atomic<unsigned> readers_left_{0};
  std::atomic<unsigned> workers_left_{0};
  std::atomic<unsigned> uploaders_left_{0};
  std::atomic<std::size_t> next_source_{0};
  BoundedQueue<ChunkJob> chunks_;
  BoundedQueue<PackJob> packs_;
  std::mutex claims_mutex_;
  std::unordered_set<ChunkId, ChunkIdHash> claimed_;
  std::mutex pack_mutex_;
  PackJob current_;
  std::mutex results_mutex_;
  std::condition_variable results_changed_;
  std::vector<UploadedPack> pending_;
  bool uploads_done_ = false;
  std::size_t packs_sent_ = 0;
  std::uint64_t bytes_sent_ = 0;
  std::stop_callback<Wake> on_stop_;
};

}  // namespace

PutReport Vault::put(std::vector<PutFile> files, bool replace, TransferProgress& progress, std::stop_token stop) {
  PutReport report;
  std::vector<PutFile> todo;
  std::vector<std::string> conflicts;
  for (PutFile& file : files) {
    const FileEntry* existing = state_.file(file.name);
    if (existing != nullptr && existing->size == file.size && existing->mtime_ns == file.mtime_ns) {
      ++report.unchanged;
      report.total_bytes += file.size;
    } else if (existing != nullptr && !replace) {
      conflicts.push_back(file.name);
    } else {
      todo.push_back(std::move(file));
    }
  }
  if (!conflicts.empty()) {
    throw VaultError("'" + conflicts.front() + "' already exists in the vault with other content; pass --replace" +
                     " to overwrite it" +
                     (conflicts.size() > 1 ? " (and " + std::to_string(conflicts.size() - 1) + " more)" : ""));
  }
  if (todo.empty()) {
    return report;
  }
  Delta names;
  for (const PutFile& file : todo) {
    FileEntry entry;
    entry.name = file.name;
    names.files.emplace(file.name, std::move(entry));
  }
  state_.check_names(names);
  std::vector<Source> sources(todo.size());
  for (std::size_t i = 0; i < todo.size(); ++i) {
    sources[i].file = &todo[i];
    progress.total += todo[i].size;
  }
  Uploader uploader(*this, sources, progress, stop);
  const std::vector<UploadedPack> rest = uploader.run();
  Delta delta = delta_of(static_cast<std::uint32_t>(state_.packs().size()), rest);
  CommitChecks checks;
  const std::int64_t now = unix_now();
  for (Source& source : sources) {
    const std::string& name = source.file->name;
    if (!source.failure.empty()) {
      report.failures.emplace_back(name, source.failure);
      continue;
    }
    const bool existed = state_.file(name) != nullptr;
    if (!existed) {
      checks.absent.push_back(name);
    }
    ++(existed ? report.replaced : report.added);
    report.total_bytes += source.size;
    delta.files.emplace(name, FileEntry{name, source.size, source.mtime_ns, source.mode, now, std::move(source.ids)});
  }
  bool sent = false;
  try {
    if (!delta.empty()) {
      commit(std::move(delta), checks, stop, [&] { sent = true; });
    }
  } catch (...) {
    if (!sent) {
      delete_packs(*transport_, rest);
    }
    throw;
  }
  report.packs = uploader.packs_sent();
  report.uploaded_bytes = uploader.bytes_sent();
  return report;
}

}  // namespace tgvault
