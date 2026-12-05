// Vault::get: the restore pipeline.
//
//   plan (calling thread) --packs--> downloaders --blobs--> workers --pwrite--> output files
//
// The plan groups the needed chunks by pack, so every pack is fetched once even when many
// files, or many places in one file, share its chunks. Downloaders fetch packs in parallel,
// asking only for the span that holds needed blobs (HTTP Range, or a direct read on a local
// server). Workers authenticate, decompress and verify each blob, then write it straight to its
// offsets in private temporary files. Only when every byte is written and verified are the files
// moved into place. A budget of (downloads + 2) pack buffers bounds memory.

#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <semaphore>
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

std::vector<PackPlan> plan_restore(const State& state, const std::vector<GetTarget>& targets,
                                   const std::vector<std::unique_ptr<OutputFile>>& outputs) {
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
        workers_(options.threads != 0 ? options.threads : std::max(1U, std::thread::hardware_concurrency())),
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
  for (const GetTarget& target : targets) {
    check_destination(target.destination, overwrite);
  }
  std::vector<std::unique_ptr<OutputFile>> outputs;
  outputs.reserve(targets.size());
  for (const GetTarget& target : targets) {
    outputs.push_back(std::make_unique<OutputFile>(target.destination, target.entry->size, overwrite));
    progress.total += target.entry->size;
  }
  const std::vector<PackPlan> plans = plan_restore(state_, targets, outputs);
  Restorer restorer(state_, *transport_, keys_, options_, plans, progress, std::move(stop));
  restorer.run();
  for (std::size_t i = 0; i < targets.size(); ++i) {
    outputs[i]->finish(overwrite, targets[i].entry->mtime_ns, targets[i].entry->mode);
  }
}

}  // namespace tgvault
