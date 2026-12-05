// Vault::get: the restore pipeline.
//
//   plan (calling thread) --packs--> downloaders --blobs--> workers --pwrite--> output files
//
// The plan groups the needed chunks by pack, so every pack is fetched once even when many
// files, or many places in one file, share its chunks. Downloaders fetch packs in parallel,
// asking only for the span that holds needed blobs (HTTP Range, or a direct read on a local
// server). Workers authenticate, decompress and verify each blob, then write it straight to its
// offsets in private temporary files. Only when every byte is written and verified are the files
// moved into place. A budget of (downloads + 2) pack buffers bounds memory, and files are restored
// in batches that keep the open temporary files within the process's descriptor limit.

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <semaphore>
#include <span>
#include <string>
#include <sys/resource.h>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <tgvault/concurrency.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/files.hpp>
#include <tgvault/vault.hpp>

namespace tgvault {

namespace {

constexpr std::ptrdiff_t kMaxBuffers = 1024;
constexpr std::chrono::milliseconds kBudgetPoll{100};
/// Descriptors left to everything but the output files: connections, standard streams, caches.
constexpr rlim_t kReservedFiles = 64;
constexpr std::size_t kMinOpenOutputs = 8;
constexpr std::size_t kMaxOpenOutputs = std::size_t{1} << 16U;

struct Target {
  OutputFile* file = nullptr;
  std::uint64_t offset = 0;
};

struct BlobJob {
  ChunkId id{};
  BlobLoc loc;
  std::vector<Target> targets;
};

struct PackPlan {
  std::uint32_t pack = 0;
  std::vector<BlobJob> blobs;
};

using Budget = std::counting_semaphore<kMaxBuffers>;

/// Downloaded bytes [base, base + data.size()) of a pack; returns its budget slot when freed.
class PackBuffer {
 public:
  PackBuffer(Bytes data, std::uint64_t base, Budget& budget) : data_(std::move(data)), base_(base), budget_(&budget) {}
  PackBuffer(const PackBuffer&) = delete;
  PackBuffer(PackBuffer&&) = delete;
  PackBuffer& operator=(const PackBuffer&) = delete;
  PackBuffer& operator=(PackBuffer&&) = delete;
  ~PackBuffer() { budget_->release(); }

  /// The sealed blob at `loc`; it lies inside the buffer by construction of the span.
  [[nodiscard]] ByteView blob(const BlobLoc& loc) const {
    return ByteView(data_).subspan(static_cast<std::size_t>(loc.offset - base_), loc.stored_size);
  }

 private:
  Bytes data_;
  std::uint64_t base_;
  Budget* budget_;
};

struct DecodeJob {
  std::shared_ptr<const PackBuffer> buffer;
  const BlobJob* blob = nullptr;
};

void acquire(Budget& budget, const FailureLatch& latch) {
  while (!budget.try_acquire_for(kBudgetPoll)) {
    if (latch.stopped()) {
      throw CancelledError();
    }
  }
}

/// The byte span of `plan`'s pack to fetch: only the needed blobs, unless they cover most of it.
std::pair<std::uint64_t, std::uint64_t> span_of(const PackPlan& plan, const PackRef& pack) {
  std::uint64_t first = pack.size;
  std::uint64_t last = 0;
  for (const BlobJob& blob : plan.blobs) {
    first = std::min(first, blob.loc.offset);
    last = std::max(last, blob.loc.offset + blob.loc.stored_size);
  }
  if ((last - first) * 4 >= pack.size * 3) {
    return {0, pack.size};
  }
  return {first, last};
}

/// Output files one batch of a restore may keep open: half of what the soft RLIMIT_NOFILE
/// leaves after kReservedFiles.
std::size_t open_outputs_budget() {
  rlimit limit{};
  if (::getrlimit(RLIMIT_NOFILE, &limit) != 0 || limit.rlim_cur == RLIM_INFINITY) {
    return kMaxOpenOutputs;
  }
  const rlim_t spare = limit.rlim_cur > kReservedFiles ? limit.rlim_cur - kReservedFiles : 0;
  return std::clamp(static_cast<std::size_t>(spare / 2), kMinOpenOutputs, kMaxOpenOutputs);
}

/// Throws VaultError when the destination of one target is a directory on the way to another's,
/// as for "d/a" and "d/a/b" from a catalog written before such names were refused.
void check_layout(const std::vector<GetTarget>& targets) {
  std::unordered_map<std::string, const FileEntry*> files;
  for (const GetTarget& target : targets) {
    files.emplace(target.destination.lexically_normal().string(), target.entry);
  }
  for (const GetTarget& target : targets) {
    for (std::filesystem::path dir = target.destination.lexically_normal().parent_path(); dir.has_relative_path();
         dir = dir.parent_path()) {
      if (const auto file = files.find(dir.string()); file != files.end()) {
        throw VaultError("'" + file->second->name + "' and '" + target.entry->name +
                         "' cannot both be restored: " + dir.string() +
                         " would have to be both a file and a directory; remove one of them with " + "`tgvault rm`");
      }
    }
  }
}

std::vector<PackPlan> plan_restore(const State& state, std::span<const GetTarget> targets,
                                   std::span<const std::unique_ptr<OutputFile>> outputs) {
  std::map<std::uint32_t, PackPlan> plans;
  std::unordered_map<ChunkId, std::pair<std::uint32_t, std::size_t>, ChunkIdHash> seen;
  for (std::size_t i = 0; i < targets.size(); ++i) {
    std::uint64_t offset = 0;
    for (const ChunkId& id : targets[i].entry->chunks) {
      const BlobLoc* loc = state.find(id);
      if (loc == nullptr) {
        throw IntegrityError("'" + targets[i].entry->name + "' uses a chunk that is not stored");
      }
      auto [it, added] = seen.try_emplace(id, loc->pack, 0);
      PackPlan& plan = plans[loc->pack];
      if (added) {
        plan.pack = loc->pack;
        it->second.second = plan.blobs.size();
        plan.blobs.push_back({id, *loc, {}});
      }
      plan.blobs[it->second.second].targets.push_back({outputs[i].get(), offset});
      offset += loc->raw_size;
    }
  }
  std::vector<PackPlan> ordered;
  ordered.reserve(plans.size());
  for (auto& [pack, plan] : plans) {
    ordered.push_back(std::move(plan));
  }
  return ordered;
}

/// The downloaders and workers of one restore: downloaders fetch the planned span of each pack
/// and queue its blobs; workers authenticate, decompress and write them to their targets.
class Restorer {
 public:
  Restorer(const State& state, Transport& transport, const VaultKeys& keys, const EngineOptions& options,
           const std::vector<PackPlan>& plans, TransferProgress& progress, std::stop_token stop)
      : state_(&state),
        transport_(&transport),
        keys_(&keys),
        plans_(&plans),
        progress_(&progress),
        workers_(options.worker_threads()),
        downloaders_(static_cast<unsigned>(
            std::min<std::size_t>(std::max(1U, options.downloads), std::max<std::size_t>(1, plans.size())))),
        budget_(std::min<std::ptrdiff_t>(kMaxBuffers, downloaders_ + 2)),
        latch_(std::move(stop)),
        decode_(std::size_t{2} * workers_),
        downloaders_left_(downloaders_) {}

  /// Fetches, verifies and writes every planned blob; rethrows the first failure, or throws
  /// CancelledError when stopped.
  void run() {
    const std::stop_callback close_on_stop(latch_.token(), [this] { decode_.close(); });
    {
      std::vector<std::jthread> threads;
      threads.reserve(std::size_t{downloaders_} + workers_);
      for (unsigned i = 0; i < downloaders_; ++i) {
        threads.emplace_back([this] { download(); });
      }
      for (unsigned i = 0; i < workers_; ++i) {
        threads.emplace_back([this] { latch_.guard([this] { decode(); }); });
      }
    }
    latch_.rethrow();
  }

 private:
  void download() {
    latch_.guard([this] {
      for (std::size_t p = next_plan_++; p < plans_->size() && !latch_.stopped(); p = next_plan_++) {
        if (!fetch((*plans_)[p])) {
          return;
        }
      }
    });
    if (--downloaders_left_ == 0) {
      decode_.close();
    }
  }

  /// Downloads the planned span of one pack and queues its blobs; false once the queue closed.
  bool fetch(const PackPlan& plan) {
    const PackRef& pack = state_->packs()[plan.pack];
    const auto [first, last] = span_of(plan, pack);
    acquire(budget_, latch_);
    std::shared_ptr<const PackBuffer> buffer;
    try {
      buffer = std::make_shared<const PackBuffer>(
          transport_->fetch(pack.file_id, pack.size, first, last - first, latch_.token()), first, budget_);
    } catch (...) {
      budget_.release();
      throw;
    }
    progress_->network += last - first;
    for (const BlobJob& blob : plan.blobs) {
      if (!decode_.push({buffer, &blob})) {
        return false;
      }
    }
    return true;
  }

  void decode() {
    while (std::optional<DecodeJob> job = decode_.pop()) {
      if (latch_.stopped()) {
        return;
      }
      const BlobJob& blob = *job->blob;
      const Bytes plain = open_blob(*keys_, blob.id, blob.loc, job->buffer->blob(blob.loc));
      job->buffer.reset();
      for (const Target& target : blob.targets) {
        target.file->write_at(plain, target.offset);
        progress_->done += plain.size();
      }
    }
  }

  const State* state_;
  Transport* transport_;
  const VaultKeys* keys_;
  const std::vector<PackPlan>* plans_;
  TransferProgress* progress_;
  unsigned workers_;
  unsigned downloaders_;
  Budget budget_;
  FailureLatch latch_;
  BoundedQueue<DecodeJob> decode_;
  std::atomic<std::size_t> next_plan_{0};
  std::atomic<unsigned> downloaders_left_;
};

}  // namespace

void Vault::get(const std::vector<GetTarget>& targets, bool overwrite, TransferProgress& progress,
                std::stop_token stop) {
  check_layout(targets);
  for (const GetTarget& target : targets) {
    check_destination(target.destination, overwrite);
    progress.total += target.entry->size;
  }
  const std::size_t batch = open_outputs_budget();
  std::vector<std::unique_ptr<OutputFile>> outputs;
  outputs.reserve(targets.size());
  for (std::size_t begin = 0; begin < targets.size(); begin += batch) {
    const std::size_t count = std::min(batch, targets.size() - begin);
    for (std::size_t i = begin; i < begin + count; ++i) {
      outputs.push_back(std::make_unique<OutputFile>(targets[i].destination, targets[i].entry->size, overwrite));
    }
    const std::span<const GetTarget> batch_targets = std::span(targets).subspan(begin, count);
    const std::span<const std::unique_ptr<OutputFile>> batch_outputs = std::span(outputs).subspan(begin, count);
    const std::vector<PackPlan> plans = plan_restore(state_, batch_targets, batch_outputs);
    Restorer(state_, *transport_, keys_, options_, plans, progress, stop).run();
    // Sealing closes the batch's descriptors; fsyncs of many small files go faster side by side.
    parallel_for(count, options_.worker_threads(), stop, [&](std::size_t i) {
      batch_outputs[i]->seal(batch_targets[i].entry->mtime_ns, batch_targets[i].entry->mode);
    });
  }
  publish_all(outputs, overwrite);
}

}  // namespace tgvault
