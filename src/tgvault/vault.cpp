#include <algorithm>
#include <array>
#include <chrono>
#include <type_traits>

#include <tgvault/concurrency.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/pacer.hpp>
#include <tgvault/vault.hpp>

namespace tgvault {

namespace {

constexpr std::string_view kRootCaption =
    "tgvault: the root of this vault. Keep this message pinned and never delete it.";
/// The newest changes ride inside the root; past this size they move to a segment document.
constexpr std::size_t kTailLimit = std::size_t{512} << 10U;
/// More segments than this trigger a compaction into as few as possible.
constexpr std::size_t kMaxSegments = 16;
/// Pauses before the pinned root is read again while it is older than a root already seen:
/// Telegram may serve a stale pinned message for a moment after an edit. An older root that
/// outlasts them is a rollback.
constexpr std::array<std::chrono::milliseconds, 3> kStaleRootPauses{
    std::chrono::milliseconds{250}, std::chrono::milliseconds{500}, std::chrono::milliseconds{1000}};

std::int64_t unix_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// Opens a catalog document with `open`, which throws IntegrityError for bytes it rejects. The
/// cached copy is tried first; when it is missing or rejected, Telegram's copy decides, and the
/// cache keeps it once it opens.
template <class Open>
std::invoke_result_t<const Open&, ByteView> open_document(Transport& transport, const CatalogCache* cache,
                                                          const std::string& file_id, const std::string& file_unique_id,
                                                          std::uint64_t size, std::stop_token stop, const Open& open) {
  std::optional<Bytes> cached = cache != nullptr ? cache->load(file_unique_id) : std::nullopt;
  if (cached && cached->size() == size) {
    try {
      return open(*cached);
    } catch (const IntegrityError&) {
      // A damaged cache entry must not pass for a wrong passphrase or damaged data.
      const Bytes fresh = transport.fetch(file_id, size, 0, size, stop);
      if (fresh == *cached) {
        throw;
      }
      auto opened = open(fresh);
      cache->store(file_unique_id, fresh);
      return opened;
    }
  }
  const Bytes data = transport.fetch(file_id, size, 0, size, stop);
  auto opened = open(data);
  if (cache != nullptr) {
    cache->store(file_unique_id, data);
  }
  return opened;
}

/// The chat's pinned message, which must be a vault root.
Document pinned_root(Transport& transport, std::stop_token stop) {
  std::optional<Document> pinned = transport.pinned_document(stop);
  if (!pinned) {
    throw VaultError("this chat has no vault: run `tgvault init` first, or pin the vault root again");
  }
  if (pinned->file_name != kRootFileName) {
    throw VaultError(
        "the chat's latest pinned message is not the vault root: unpin newer messages, or run `tgvault init` "
        "for a new vault");
  }
  return std::move(*pinned);
}

/// Calls `read` again after each pause of kStaleRootPauses while `stale` holds for what it read.
/// @return What was read last.
template <class Root, class Read, class Stale>
Root reread_while_stale(Root root, const Read& read, const Stale& stale, std::stop_token stop) {
  for (const std::chrono::milliseconds pause : kStaleRootPauses) {
    if (!stale(root)) {
      break;
    }
    sleep_for(pause, stop);
    root = read();
  }
  return root;
}

/// The error for a pinned root older than generation `seen`; `outcome` says what the command left
/// done. Deleting the cache would let the next command write over a root that Telegram only
/// shows late, so the advice puts waiting first.
VaultError rollback_error(std::uint64_t seen, std::uint64_t pinned, const CatalogCache* cache,
                          std::string_view outcome) {
  std::string message = "the vault root went back from generation " + std::to_string(seen) + " to " +
                        std::to_string(pinned) +
                        ": Telegram may still be showing an older root, or an older copy was pinned or written back, "
                        "or another tgvault process overwrote newer changes; " +
                        std::string(outcome) + ". Retry in a minute";
  if (cache != nullptr) {
    message += "; if the root stays older and that older catalog is what you want, delete " + cache->dir().string() +
               " and retry";
  }
  return VaultError{message};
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
  Document doc = pinned_root(transport, stop);
  std::pair<std::unique_ptr<Vault>, RootData> unlocked =
      open_document(transport, cache, doc.file_id, doc.file_unique_id, doc.size, stop, [&](ByteView bytes) {
        std::unique_ptr<Vault> vault = unlock(transport, passphrase, options, cache, bytes);
        RootData data = open_root(vault->keys_, bytes);
        return std::pair(std::move(vault), std::move(data));
      });
  std::unique_ptr<Vault> vault = std::move(unlocked.first);
  PinnedRoot pinned{std::move(doc), std::move(unlocked.second)};
  if (const std::optional<RootMark> mark =
          cache != nullptr ? cache->load_mark(to_hex(pinned.data.vault_id)) : std::nullopt) {
    pinned = reread_while_stale(
        std::move(pinned),
        [&] {
          Document next = pinned_root(transport, stop);
          RootData data = vault->read_root(next, stop);
          return PinnedRoot{std::move(next), std::move(data)};
        },
        [&](const PinnedRoot& root) { return root.data.generation < mark->generation; }, stop);
    if (pinned.data.generation < mark->generation) {
      throw rollback_error(mark->generation, pinned.data.generation, cache, "nothing was changed");
    }
    if (pinned.data.generation == mark->generation && pinned.doc.file_unique_id != mark->file_unique_id) {
      vault->warning_ = "the vault root of generation " + std::to_string(mark->generation) +
                        " is not the one this computer saw: two tgvault processes changed the vault at the same "
                        "time and one change was lost; check `tgvault ls`";
    }
  }
  vault->install(std::move(pinned), stop);
  vault->check_options();
  return vault;
}

std::unique_ptr<Vault> Vault::unlock(Transport& transport, std::string_view passphrase, const EngineOptions& options,
                                     const CatalogCache* cache, ByteView root) {
  const RootHeader header = read_root_header(root);
  return std::unique_ptr<Vault>(new Vault(transport, VaultKeys(passphrase, header.salt, header.log_n), options, cache));
}

RootData Vault::read_root(const Document& doc, std::stop_token stop) const {
  return open_document(*transport_, cache_, doc.file_id, doc.file_unique_id, doc.size, stop,
                       [&](ByteView bytes) { return open_root(keys_, bytes); });
}

void Vault::install(PinnedRoot root, std::stop_token stop) {
  const RootData& data = root.data;
  std::vector<Bytes> fragments(data.segments.size());
  parallel_for(data.segments.size(), options_.downloads, stop, [&](std::size_t i) {
    const SegmentRef& ref = data.segments[i];
    fragments[i] = open_document(*transport_, cache_, ref.file_id, ref.file_unique_id, ref.size, stop,
                                 [&](ByteView sealed) { return open_segment(keys_, data.vault_id, ref.seq, sealed); });
  });
  Bytes stream;
  for (Bytes& fragment : fragments) {
    stream.insert(stream.end(), fragment.begin(), fragment.end());
    Bytes().swap(fragment);
  }
  State state;
  apply_stream(state, stream);
  state.apply(data.tail);
  {
    const std::scoped_lock lock(state_mutex_);
    state_ = std::move(state);
  }
  root_ = std::move(root.data);
  root_doc_ = std::move(root.doc);
  if (cache_ != nullptr) {
    std::vector<std::string> keep;
    keep.reserve(root_.segments.size() + 1);
    keep.push_back(root_doc_.file_unique_id);
    for (const SegmentRef& ref : root_.segments) {
      keep.push_back(ref.file_unique_id);
    }
    cache_->retain(keep);
  }
  record_mark();
}

void Vault::record_mark() const {
  if (cache_ != nullptr) {
    cache_->store_mark(to_hex(root_.vault_id), {root_.generation, root_doc_.file_unique_id});
  }
}

void Vault::refresh(std::stop_token stop) {
  // Nothing while the pinned root is this vault's own.
  const auto read = [&]() -> std::optional<PinnedRoot> {
    std::optional<Document> doc = transport_->pinned_document(stop);
    if (!doc || doc->message_id != root_doc_.message_id || doc->file_name != kRootFileName) {
      throw VaultError("the vault root (message " + std::to_string(root_doc_.message_id) +
                       ") is no longer the chat's latest pinned message; pin it again and retry");
    }
    if (doc->file_unique_id == root_doc_.file_unique_id) {
      return std::nullopt;
    }
    RootData data = read_root(*doc, stop);
    return PinnedRoot{std::move(*doc), std::move(data)};
  };
  std::optional<PinnedRoot> pinned = reread_while_stale(
      read(), read,
      [&](const std::optional<PinnedRoot>& root) { return root && root->data.generation < root_.generation; }, stop);
  if (!pinned) {
    return;
  }
  if (pinned->data.generation < root_.generation) {
    // Earlier commits of the same command, such as the checkpoints of a put, may be in.
    throw rollback_error(root_.generation, pinned->data.generation, cache_, "nothing more was committed");
  }
  if (pinned->data.generation == root_.generation) {
    // Two writers committed on top of the same root and the later edit replaced the earlier one.
    // The survivor becomes the mark, so that the next run does not report the loss again.
    if (cache_ != nullptr) {
      cache_->store_mark(to_hex(pinned->data.vault_id), {pinned->data.generation, pinned->doc.file_unique_id});
    }
    throw VaultError(
        "another tgvault process changed this vault at the same time and one of the two changes was "
        "lost (two different roots of generation " +
        std::to_string(root_.generation) +
        "); nothing more was committed: check `tgvault ls` and run the command again");
  }
  install(std::move(*pinned), stop);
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
  state_.check_names(delta);

  RootData next = root_;
  next.generation += 1;
  next.tail.merge(Delta(delta));
  std::vector<SegmentRef> written;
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
        // The superseded segments stay in the chat: a root that replaces this one in a lost
        // update, or an older root restored on purpose, still references them.
        next.segments.clear();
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
  record_mark();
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
