#include <algorithm>
#include <chrono>

#include <tgvault/concurrency.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/vault.hpp>

namespace tgvault {

namespace {

constexpr std::string_view kRootCaption =
    "tgvault: the root of this vault. Keep this message pinned and never delete it.";
/// The newest changes ride inside the root; past this size they move to a segment document.
constexpr std::size_t kTailLimit = std::size_t{512} << 10U;
/// More segments than this trigger a compaction into as few as possible.
constexpr std::size_t kMaxSegments = 16;

std::int64_t unix_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// A catalog document from the cache, or downloaded (and then cached).
Bytes fetch_cached(Transport& transport, const CatalogCache* cache, const std::string& file_id,
                   const std::string& file_unique_id, std::uint64_t size, std::stop_token stop) {
  if (cache != nullptr) {
    if (std::optional<Bytes> cached = cache->load(file_unique_id); cached && cached->size() == size) {
      return std::move(*cached);
    }
  }
  Bytes data = transport.fetch(file_id, size, 0, size, stop);
  if (cache != nullptr) {
    cache->store(file_unique_id, data);
  }
  return data;
}

std::vector<std::int64_t> message_ids(const std::vector<SegmentRef>& segments) {
  std::vector<std::int64_t> ids;
  ids.reserve(segments.size());
  for (const SegmentRef& ref : segments) {
    ids.push_back(ref.message_id);
  }
  return ids;
}

void delete_quietly(Transport& transport, const std::vector<std::int64_t>& message_ids) noexcept {
  if (message_ids.empty()) {
    return;
  }
  try {
    transport.delete_messages(message_ids, {});
  } catch (...) {  // NOLINT(bugprone-empty-catch): cleanup must never hide the original error
  }
}

}  // namespace

Vault::Vault(Transport& transport, VaultKeys keys, const EngineOptions& options, const CatalogCache* cache)
    : transport_(&transport), keys_(std::move(keys)), options_(options), cache_(cache) {}

void Vault::check_options() const {
  const std::uint64_t smallest = kPackHeader.size() + root_.chunk_params.max_size + kSealOverhead;
  if (options_.pack_size > transport_->document_limit()) {
    throw VaultError("the pack size exceeds what this Bot API server lets a bot download back");
  }
  if (options_.pack_size < smallest) {
    throw VaultError("the pack size must be at least " + std::to_string(smallest) + " bytes for this vault");
  }
}

std::unique_ptr<Vault> Vault::create(Transport& transport, std::string_view passphrase, const CreateOptions& create,
                                     const EngineOptions& options, const CatalogCache* cache, std::stop_token stop) {
  if (const std::optional<Document> pinned = transport.pinned_document(stop);
      pinned && pinned->file_name == kRootFileName) {
    throw VaultError("this chat already holds a vault (pinned message " + std::to_string(pinned->message_id) + ")");
  }
  create.chunk_params.validate();
  std::unique_ptr<Vault> vault(
      new Vault(transport, VaultKeys::generate(passphrase, create.scrypt_log_n), options, cache));
  RootData& root = vault->root_;
  random_bytes(root.vault_id);
  root.created = unix_now();
  root.chunk_params = create.chunk_params;
  vault->check_options();
  const Bytes sealed = seal_root(vault->keys_, root);
  const Document doc = transport.send_document(kRootFileName, sealed, kRootCaption, stop);
  try {
    transport.pin(doc.message_id, stop);
  } catch (...) {
    delete_quietly(transport, {doc.message_id});
    throw;
  }
  vault->root_doc_ = doc;
  if (cache != nullptr) {
    cache->store(doc.file_unique_id, sealed);
  }
  return vault;
}

std::unique_ptr<Vault> Vault::open(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                   const CatalogCache* cache, std::stop_token stop) {
  const std::optional<Document> pinned = transport.pinned_document(stop);
  if (!pinned) {
    throw VaultError("this chat has no vault: run `tgvault init` first, or pin the vault root again");
  }
  if (pinned->file_name != kRootFileName) {
    throw VaultError(
        "the chat's latest pinned message is not the vault root: unpin newer messages, or run `tgvault init` "
        "for a new vault");
  }
  const Bytes root = fetch_cached(transport, cache, pinned->file_id, pinned->file_unique_id, pinned->size, stop);
  try {
    return open_copy(transport, passphrase, options, cache, *pinned, root, stop);
  } catch (const IntegrityError&) {
    // A damaged cache entry must not pass for a wrong passphrase or a damaged root: Telegram's copy decides.
    if (cache == nullptr) {
      throw;
    }
    const Bytes fresh = transport.fetch(pinned->file_id, pinned->size, 0, pinned->size, stop);
    if (fresh == root) {
      throw;
    }
    cache->store(pinned->file_unique_id, fresh);
    return open_copy(transport, passphrase, options, cache, *pinned, fresh, stop);
  }
}

std::unique_ptr<Vault> Vault::open_copy(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                        const CatalogCache* cache, const Document& pinned, ByteView root,
                                        std::stop_token stop) {
  const RootHeader header = read_root_header(root);
  std::unique_ptr<Vault> vault(new Vault(transport, VaultKeys(passphrase, header.salt, header.log_n), options, cache));
  vault->load(pinned, root, stop);
  vault->check_options();
  return vault;
}

void Vault::load(const Document& pinned, ByteView root_bytes, std::stop_token stop) {
  RootData root = open_root(keys_, root_bytes);
  std::vector<Bytes> fragments(root.segments.size());
  parallel_for(root.segments.size(), options_.downloads, stop, [&](std::size_t i) {
    const SegmentRef& ref = root.segments[i];
    const Bytes sealed = fetch_cached(*transport_, cache_, ref.file_id, ref.file_unique_id, ref.size, stop);
    try {
      fragments[i] = open_segment(keys_, root.vault_id, ref.seq, sealed);
    } catch (const IntegrityError&) {
      // A damaged cache entry: fetch it again before giving up.
      const Bytes fresh = transport_->fetch(ref.file_id, ref.size, 0, ref.size, stop);
      fragments[i] = open_segment(keys_, root.vault_id, ref.seq, fresh);
      if (cache_ != nullptr) {
        cache_->store(ref.file_unique_id, fresh);
      }
    }
  });
  Bytes stream;
  for (Bytes& fragment : fragments) {
    stream.insert(stream.end(), fragment.begin(), fragment.end());
    Bytes().swap(fragment);
  }
  State state;
  apply_stream(state, stream);
  state.apply(root.tail);
  {
    const std::scoped_lock lock(state_mutex_);
    state_ = std::move(state);
  }
  root_ = std::move(root);
  root_doc_ = pinned;
  if (cache_ != nullptr) {
    std::vector<std::string> keep;
    keep.reserve(root_.segments.size() + 1);
    keep.push_back(pinned.file_unique_id);
    for (const SegmentRef& ref : root_.segments) {
      keep.push_back(ref.file_unique_id);
    }
    cache_->retain(keep);
  }
}

void Vault::refresh(std::stop_token stop) {
  const std::optional<Document> pinned = transport_->pinned_document(stop);
  if (!pinned || pinned->message_id != root_doc_.message_id || pinned->file_name != kRootFileName) {
    throw VaultError("the vault root (message " + std::to_string(root_doc_.message_id) +
                     ") is no longer the chat's latest pinned message; pin it again and retry");
  }
  if (pinned->file_unique_id == root_doc_.file_unique_id) {
    return;
  }
  const Bytes root = fetch_cached(*transport_, cache_, pinned->file_id, pinned->file_unique_id, pinned->size, stop);
  load(*pinned, root, stop);
}

bool Vault::has_chunk(const ChunkId& id) const {
  const std::shared_lock lock(state_mutex_);
  return state_.find(id) != nullptr;
}

std::vector<SegmentRef> Vault::write_segments(RootData& root, ByteView stream, std::stop_token stop) {
  const std::size_t step = fragment_size();
  std::vector<SegmentRef> written;
  try {
    for (std::size_t offset = 0; offset < stream.size(); offset += step) {
      const ByteView fragment = stream.subspan(offset, std::min(step, stream.size() - offset));
      const std::uint64_t seq = root.next_seq++;
      const Bytes sealed = seal_segment(keys_, root.vault_id, seq, fragment);
      const Document doc =
          transport_->send_document("tgvault-segment-" + std::to_string(seq) + ".bin", sealed, {}, stop);
      written.push_back({seq, doc.message_id, doc.file_id, doc.file_unique_id, doc.size});
      if (cache_ != nullptr) {
        cache_->store(doc.file_unique_id, sealed);
      }
    }
  } catch (...) {
    delete_quietly(*transport_, message_ids(written));
    throw;
  }
  root.segments.insert(root.segments.end(), written.begin(), written.end());
  return written;
}

std::size_t Vault::fragment_size() const {
  return std::min<std::size_t>(kSegmentFragmentSize, static_cast<std::size_t>(transport_->document_limit() / 4 * 3));
}

void Vault::commit(Delta delta, const CommitChecks& checks, std::stop_token stop,
                   const std::function<void()>& before_root_write) {
  const std::scoped_lock lock(commit_mutex_);
  refresh(stop);
  for (const std::string& name : checks.absent) {
    if (state_.file(name) != nullptr) {
      throw VaultError("'" + name +
                       "' was stored by another tgvault process meanwhile; pass --replace to overwrite it");
    }
  }
  for (const std::string& name : checks.present) {
    if (state_.file(name) == nullptr) {
      throw VaultError("'" + name + "' is not in the vault");
    }
  }
  if (delta.first_pack != state_.packs().size()) {
    delta.rebase(static_cast<std::uint32_t>(state_.packs().size()));
  }
  state_.check(delta);

  RootData next = root_;
  next.generation += 1;
  next.tail.merge(Delta(delta));
  std::vector<SegmentRef> written;
  std::vector<SegmentRef> superseded;
  bool root_sent = false;
  try {
    Writer tail;
    next.tail.write(tail);
    const std::size_t tail_limit =
        std::min<std::size_t>(kTailLimit, static_cast<std::size_t>(transport_->document_limit() / 4));
    if (tail.data().size() > tail_limit) {
      // The tail moves out to segments. When that makes too many, compact everything instead.
      const std::size_t segments_after = next.segments.size() + tail.data().size() / fragment_size() + 1;
      Writer snapshot;
      if (segments_after > kMaxSegments) {
        state_.write_snapshot(snapshot);
        delta.write(snapshot);
      }
      if (segments_after > kMaxSegments && (snapshot.data().size() / fragment_size() + 1) * 2 < segments_after) {
        superseded = std::exchange(next.segments, {});
        written = write_segments(next, snapshot.data(), stop);
      } else {
        written = write_segments(next, tail.data(), stop);
      }
      next.tail = Delta{static_cast<std::uint32_t>(state_.packs().size() + delta.packs.size()), {}, {}, {}};
    }
    const Bytes sealed = seal_root(keys_, next);
    if (before_root_write) {
      before_root_write();
    }
    root_sent = true;
    root_doc_ = transport_->replace_document(root_doc_.message_id, kRootFileName, sealed, kRootCaption, stop);
    if (cache_ != nullptr) {
      cache_->store(root_doc_.file_unique_id, sealed);
    }
  } catch (...) {
    if (!root_sent) {
      delete_quietly(*transport_, message_ids(written));
    }
    throw;
  }
  {
    const std::scoped_lock state_lock(state_mutex_);
    state_.apply(delta);
  }
  root_ = std::move(next);
  delete_quietly(*transport_, message_ids(superseded));
}

std::vector<std::string> Vault::remove(std::span<const std::string> names, std::stop_token stop) {
  Delta delta;
  delta.first_pack = static_cast<std::uint32_t>(state_.packs().size());
  CommitChecks checks;
  std::vector<std::string> removed;
  const auto add = [&](const std::string& name) {
    if (delta.files.emplace(name, std::nullopt).second) {
      removed.push_back(name);
      checks.present.push_back(name);
    }
  };
  for (const std::string& name : names) {
    if (name.ends_with('/')) {
      const std::vector<const FileEntry*> under = state_.files_under(name);
      if (under.empty()) {
        throw VaultError("'" + name + "' is not in the vault");
      }
      for (const FileEntry* entry : under) {
        add(entry->name);
      }
    } else if (state_.file(name) != nullptr) {
      add(name);
    } else {
      throw VaultError("'" + name + "' is not in the vault");
    }
  }
  commit(std::move(delta), checks, stop);
  return removed;
}

}  // namespace tgvault
