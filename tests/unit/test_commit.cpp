// Vault::commit and Vault::remove: concurrent writers, the pinned-root check, segment flushes and
// compaction, failure handling and has_chunk() during commits.

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/scan.hpp>
#include <tgvault/vault.hpp>

#include "fake_transport.hpp"
#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::Call;
using testing::error_of;
using testing::FakeMessage;
using testing::FakeTransport;
using testing::Fault;
using testing::random_bytes;
using testing::TempDir;

constexpr std::string_view kPassphrase = "correct horse";
constexpr ChunkParams kSmallChunks{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
/// Tail limit 16 KiB and segment fragments of 48 KiB, so a few commits reach the segments.
constexpr std::uint64_t kSmallLimit = std::uint64_t{64} << 10U;
constexpr std::string_view kSegmentPrefix = "tgvault-segment-";

EngineOptions engine_options() {
  EngineOptions options;
  options.pack_size = std::uint64_t{32} << 10U;
  options.uploads = 2;
  options.downloads = 2;
  options.threads = 2;
  options.zstd_level = 1;
  return options;
}

std::unique_ptr<Vault> create_vault(FakeTransport& chat) {
  return Vault::create(chat, kPassphrase, {.scrypt_log_n = 10, .chunk_params = kSmallChunks}, engine_options(), nullptr,
                       {});
}

std::unique_ptr<Vault> open_vault(FakeTransport& chat) {
  return Vault::open(chat, kPassphrase, engine_options(), nullptr, {});
}

/// Writes local files and stores them through put(), and restores them through get().
class Files {
 public:
  void put(Vault& vault, const std::string& name, ByteView data, bool replace = false) {
    const std::filesystem::path path = dir_ / ("in-" + std::to_string(next_++));
    testing::write_file(path, data);
    const std::int64_t mtime_ns = 1'700'000'000'000'000'000 + next_;
    testing::set_mtime(path, mtime_ns);
    std::vector<PutFile> files{PutFile{path, name, data.size(), mtime_ns, 0644}};
    TransferProgress progress;
    const PutReport report = vault.put(std::move(files), replace, progress, {});
    ASSERT_TRUE(report.failures.empty());
  }

  Bytes get(Vault& vault, const std::string& name) {
    const FileEntry* entry = vault.state().file(name);
    if (entry == nullptr) {
      ADD_FAILURE() << "'" << name << "' is not in the vault";
      return {};
    }
    const std::filesystem::path path = dir_ / ("out-" + std::to_string(next_++));
    TransferProgress progress;
    vault.get({GetTarget{entry, path}}, false, progress, {});
    return testing::read_file(path);
  }

 private:
  TempDir dir_;
  std::int64_t next_ = 0;
};

/// A delta that continues `vault`'s pack numbering and changes nothing yet.
Delta empty_delta(const Vault& vault) {
  Delta delta;
  delta.first_pack = static_cast<std::uint32_t>(vault.state().packs().size());
  return delta;
}

/// Adds `count` empty files with long names: about 100 bytes of catalog each.
void add_names(Delta& delta, const std::string& prefix, std::size_t count) {
  for (std::size_t i = 0; i < count; ++i) {
    FileEntry entry;
    entry.name = prefix + std::string(80, 'n') + std::to_string(i);
    entry.mode = 0644;
    delta.files.emplace(entry.name, std::move(entry));
  }
}

void remove_names(Delta& delta, const std::string& prefix, std::size_t count) {
  for (std::size_t i = 0; i < count; ++i) {
    delta.files.emplace(prefix + std::string(80, 'n') + std::to_string(i), std::nullopt);
  }
}

/// Commits `count` new empty files under `prefix`.
void commit_names(Vault& vault, const std::string& prefix, std::size_t count) {
  Delta delta = empty_delta(vault);
  add_names(delta, prefix, count);
  vault.commit(std::move(delta), {}, {});
}

std::vector<std::string> names_of(const State& state) {
  std::vector<std::string> names;
  names.reserve(state.files().size());
  for (const auto& [name, entry] : state.files()) {
    names.push_back(name);
  }
  return names;
}

std::vector<std::int64_t> ids_of(const std::vector<FakeMessage>& messages) {
  std::vector<std::int64_t> ids;
  ids.reserve(messages.size());
  for (const FakeMessage& message : messages) {
    ids.push_back(message.id);
  }
  return ids;
}

/// Every indexed chunk of `state`'s files with its location.
std::map<ChunkId, BlobLoc> locations(const State& state) {
  std::map<ChunkId, BlobLoc> out;
  for (const auto& [name, entry] : state.files()) {
    for (const ChunkId& id : entry.chunks) {
      if (const BlobLoc* loc = state.find(id)) {
        out.emplace(id, *loc);
      }
    }
  }
  return out;
}

void expect_same_state(const State& expected, const State& actual) {
  EXPECT_EQ(expected.files(), actual.files());
  EXPECT_EQ(expected.packs(), actual.packs());
  EXPECT_EQ(expected.chunk_count(), actual.chunk_count());
  EXPECT_EQ(locations(expected), locations(actual));
}

/// The id of the chat's pinned message; throws when nothing is pinned.
std::int64_t pinned_id(const FakeTransport& chat) {
  const std::optional<std::int64_t> id = chat.pinned_id();
  if (!id) {
    throw std::runtime_error("nothing is pinned");
  }
  return *id;
}

/// The message `id`; throws when it is gone.
FakeMessage message_at(const FakeTransport& chat, std::int64_t id) {
  std::optional<FakeMessage> message = chat.message(id);
  if (!message) {
    throw std::runtime_error("message " + std::to_string(id) + " is gone");
  }
  return std::move(*message);
}

Bytes root_bytes(const FakeTransport& chat) {
  return message_at(chat, pinned_id(chat)).data;
}

/// Segment documents a fresh open of the vault downloads: every fetch but the root's.
std::size_t segments_read(FakeTransport& chat) {
  chat.reset_counters();
  open_vault(chat);
  return chat.calls(Call::kFetch) - 1;
}

// Two writers.

TEST(TwoWriters, SecondWriterRereadsTheRootAndRenumbersItsPacks) {
  FakeTransport chat;
  Files files;
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat);
  const std::unique_ptr<Vault> b = open_vault(chat);
  const Bytes x = random_bytes(40'000, 1);
  const Bytes y = random_bytes(40'000, 2);

  files.put(*a, "x", x);
  const std::size_t packs_of_a = a->state().packs().size();
  files.put(*b, "y", y);

  EXPECT_EQ(names_of(b->state()), (std::vector<std::string>{"x", "y"}));
  const std::unique_ptr<Vault> fresh = open_vault(chat);
  expect_same_state(b->state(), fresh->state());
  ASSERT_GT(fresh->state().packs().size(), packs_of_a);
  for (const ChunkId& id : fresh->state().file("y")->chunks) {
    EXPECT_GE(fresh->state().find(id)->pack, packs_of_a);
  }
  EXPECT_EQ(files.get(*fresh, "x"), x);
  EXPECT_EQ(files.get(*fresh, "y"), y);
}

TEST(TwoWriters, PutOfANameStoredMeanwhileFails) {
  FakeTransport chat;
  Files files;
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat);
  const std::unique_ptr<Vault> b = open_vault(chat);
  const Bytes from_a = random_bytes(10'000, 3);
  files.put(*a, "x", from_a);

  EXPECT_EQ(error_of<VaultError>([&] { files.put(*b, "x", random_bytes(10'000, 4)); }),
            "'x' was stored by another tgvault process meanwhile; pass --replace to overwrite it");

  const std::unique_ptr<Vault> fresh = open_vault(chat);
  expect_same_state(a->state(), fresh->state());
  EXPECT_EQ(files.get(*fresh, "x"), from_a);
}

TEST(TwoWriters, RemovalOfANameRemovedMeanwhileFails) {
  FakeTransport chat;
  Files files;
  const std::unique_ptr<Vault> creator = create_vault(chat);
  files.put(*creator, "x", random_bytes(5'000, 5));
  files.put(*creator, "keep", random_bytes(5'000, 6));
  const std::unique_ptr<Vault> a = open_vault(chat);
  const std::unique_ptr<Vault> b = open_vault(chat);
  a->remove(std::vector<std::string>{"x"}, {});

  EXPECT_EQ(error_of<VaultError>([&] { b->remove(std::vector<std::string>{"x"}, {}); }), "'x' is not in the vault");
  EXPECT_EQ(names_of(open_vault(chat)->state()), (std::vector<std::string>{"keep"}));
}

TEST(TwoWriters, AFileOverADirectoryStoredMeanwhileFails) {
  FakeTransport chat;
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat);
  const std::unique_ptr<Vault> b = open_vault(chat);
  Delta nested = empty_delta(*a);
  nested.files.emplace("d/a/b", FileEntry{"d/a/b", 0, 0, 0644, 0, {}});
  a->commit(std::move(nested), {}, {});
  chat.reset_counters();
  Delta file = empty_delta(*b);
  file.files.emplace("d/a", FileEntry{"d/a", 0, 0, 0644, 0, {}});

  EXPECT_EQ(error_of<VaultError>([&] { b->commit(std::move(file), {}, {}); }),
            "'d/a' and 'd/a/b' cannot both be stored: 'd/a' would be a file and a directory");
  EXPECT_EQ(chat.calls(Call::kReplace), 0U);
}

TEST(Commit, FailsWhenTheRootIsNoLongerTheLatestPin) {
  FakeTransport chat;
  Files files;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  files.put(*vault, "x", random_bytes(5'000, 7));
  const std::int64_t root_id = pinned_id(chat);
  const Bytes root_before = root_bytes(chat);
  chat.post("photo.jpg", random_bytes(100, 8), true);
  chat.reset_counters();
  Delta delta = empty_delta(*vault);
  add_names(delta, "new/", 3);

  EXPECT_EQ(error_of<VaultError>([&] { vault->commit(std::move(delta), {}, {}); }),
            "the vault root (message " + std::to_string(root_id) +
                ") is no longer the chat's latest pinned message; pin it again and retry");
  EXPECT_EQ(chat.calls(Call::kReplace), 0U);
  EXPECT_EQ(chat.calls(Call::kSend), 0U);
  EXPECT_EQ(message_at(chat, root_id).data, root_before);
  EXPECT_EQ(names_of(vault->state()), (std::vector<std::string>{"x"}));
}

// Remove.

class Remove : public ::testing::Test {
 public:
  void SetUp() override {
    vault_ = create_vault(chat_);
    std::uint64_t seed = 0;
    for (const char* name : {"a", "b", "p/one", "p/sub/two", "p/three", "pq", "q"}) {
      files_.put(*vault_, name, random_bytes(3'000, ++seed));
    }
    packs_ = vault_->state().packs().size();
    chat_.reset_counters();
  }

  [[nodiscard]] std::vector<std::string> remove(const std::vector<std::string>& names) const {
    return vault_->remove(names, {});
  }

  void expect_packs_kept() const {
    EXPECT_EQ(vault_->state().packs().size(), packs_);
    EXPECT_TRUE(chat_.deleted().empty());
    EXPECT_EQ(chat_.calls(Call::kDelete), 0U);
  }

  FakeTransport chat_;
  Files files_;
  std::unique_ptr<Vault> vault_;
  std::size_t packs_ = 0;
};

TEST_F(Remove, RemovesASingleName) {
  EXPECT_EQ(remove({"b"}), (std::vector<std::string>{"b"}));

  EXPECT_EQ(vault_->state().file("b"), nullptr);
  EXPECT_EQ(names_of(open_vault(chat_)->state()),
            (std::vector<std::string>{"a", "p/one", "p/sub/two", "p/three", "pq", "q"}));
  expect_packs_kept();
}

TEST_F(Remove, RemovesSeveralNamesInOneCommit) {
  EXPECT_EQ(remove({"q", "a"}), (std::vector<std::string>{"q", "a"}));

  EXPECT_EQ(chat_.calls(Call::kReplace), 1U);
  EXPECT_EQ(names_of(open_vault(chat_)->state()),
            (std::vector<std::string>{"b", "p/one", "p/sub/two", "p/three", "pq"}));
  expect_packs_kept();
}

TEST_F(Remove, APrefixRemovesEverythingUnderItInNameOrder) {
  EXPECT_EQ(remove({"p/"}), (std::vector<std::string>{"p/one", "p/sub/two", "p/three"}));

  EXPECT_EQ(names_of(open_vault(chat_)->state()), (std::vector<std::string>{"a", "b", "pq", "q"}));
  expect_packs_kept();
}

TEST_F(Remove, ANameGivenTwiceIsRemovedOnce) {
  EXPECT_EQ(remove({"p/one", "p/", "a", "a"}), (std::vector<std::string>{"p/one", "p/sub/two", "p/three", "a"}));

  EXPECT_EQ(names_of(vault_->state()), (std::vector<std::string>{"b", "pq", "q"}));
}

TEST_F(Remove, AMissingNameRemovesNothing) {
  const Bytes root_before = root_bytes(chat_);

  EXPECT_EQ(error_of<VaultError>([&] { (void)remove({"a", "missing"}); }), "'missing' is not in the vault");
  EXPECT_EQ(error_of<VaultError>([&] { (void)remove({"a", "z/"}); }), "'z/' is not in the vault");

  EXPECT_EQ(chat_.calls(Call::kReplace), 0U);
  EXPECT_EQ(root_bytes(chat_), root_before);
  EXPECT_NE(vault_->state().file("a"), nullptr);
  EXPECT_EQ(open_vault(chat_)->state().files().size(), 7U);
}

// Segments.

TEST(Segments, ATailOverItsLimitMovesToASegment) {
  FakeTransport chat(kSmallLimit);
  Files files;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  files.put(*vault, "real", random_bytes(30'000, 9));
  commit_names(*vault, "small/", 10);
  ASSERT_TRUE(chat.documents_named(kSegmentPrefix).empty());

  commit_names(*vault, "big/", 200);

  const std::vector<FakeMessage> segments = chat.documents_named(kSegmentPrefix);
  ASSERT_EQ(segments.size(), 1U);
  EXPECT_EQ(segments[0].file_name, "tgvault-segment-0.bin");
  EXPECT_LT(root_bytes(chat).size(), kSmallLimit / 4);
  const std::unique_ptr<Vault> fresh = open_vault(chat);
  expect_same_state(vault->state(), fresh->state());
  EXPECT_EQ(fresh->state().files().size(), 211U);
}

TEST(Segments, AFreshOpenRebuildsTheStateFromSegmentsAndTail) {
  FakeTransport chat(kSmallLimit);
  Files files;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  const Bytes real = random_bytes(50'000, 10);
  files.put(*vault, "real", real);
  for (int round = 0; round < 3; ++round) {
    commit_names(*vault, "r" + std::to_string(round) + "/", 200);
  }
  files.put(*vault, "later", random_bytes(20'000, 11));
  vault->remove(std::vector<std::string>{"r1/"}, {});
  ASSERT_GE(chat.documents_named(kSegmentPrefix).size(), 3U);

  const std::unique_ptr<Vault> fresh = open_vault(chat);

  expect_same_state(vault->state(), fresh->state());
  EXPECT_EQ(fresh->state().files_under("r1/").size(), 0U);
  EXPECT_EQ(files.get(*fresh, "real"), real);
}

/// Commits flushes of 200 names, each removing the previous batch, until a commit tries to delete
/// segments (a compaction) or `max_rounds` is reached; `before` gets the segments before the last. @return
/// The rounds committed.
int commit_until_compaction(Vault& vault, FakeTransport& chat, std::vector<std::int64_t>& before, int max_rounds) {
  std::size_t referenced = 0;
  for (int round = 0; round < max_rounds; ++round) {
    before = ids_of(chat.documents_named(kSegmentPrefix));
    Delta delta = empty_delta(vault);
    if (round > 0) {
      remove_names(delta, "b" + std::to_string(round - 1) + "/", 200);
    }
    add_names(delta, "b" + std::to_string(round) + "/", 200);
    vault.commit(std::move(delta), {}, {});
    const std::size_t now = segments_read(chat);
    if (now < referenced) {
      return round + 1;
    }
    referenced = now;
  }
  return max_rounds;
}

TEST(Segments, MoreThanSixteenSegmentsAreCompacted) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  std::vector<std::int64_t> before;

  const int rounds = commit_until_compaction(*vault, chat, before, 40);

  EXPECT_EQ(rounds, 17);
  EXPECT_EQ(before.size(), 16U);
  // The snapshot (live files plus the delta) fits in a few fragments, all of them new.
  const std::vector<FakeMessage> segments = chat.documents_named(kSegmentPrefix);
  ASSERT_GT(segments.size(), before.size());
  const std::vector<FakeMessage> after(segments.begin() + static_cast<std::ptrdiff_t>(before.size()), segments.end());
  ASSERT_LE(after.size(), 3U);
  EXPECT_EQ(after[0].file_name, "tgvault-segment-16.bin");
  EXPECT_GT(after[0].id, before.back());
  EXPECT_EQ(segments_read(chat), after.size());
  const std::unique_ptr<Vault> fresh = open_vault(chat);
  expect_same_state(vault->state(), fresh->state());
  EXPECT_EQ(fresh->state().files().size(), 200U);

  commit_names(*vault, "after/", 200);
  expect_same_state(vault->state(), open_vault(chat)->state());
}

TEST(Segments, ACompactionKeepsTheSupersededSegments) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  std::vector<std::int64_t> before;

  ASSERT_EQ(commit_until_compaction(*vault, chat, before, 40), 17);

  // A root that replaced this one in a lost update, or an older root restored on purpose,
  // still references them.
  EXPECT_TRUE(chat.deleted().empty());
  std::vector<std::int64_t> kept = ids_of(chat.documents_named(kSegmentPrefix));
  kept.resize(before.size());
  EXPECT_EQ(kept, before);
}

// Failures.

TEST(CommitFailure, ALostReplyOnTheRootEditThrowsAndDeletesNothing) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  commit_names(*vault, "first/", 5);
  chat.fail(Call::kReplace, 0, Fault::kLoseReply);
  Delta delta = empty_delta(*vault);
  add_names(delta, "lost/", 200);

  EXPECT_EQ(error_of<VaultError>([&] { vault->commit(std::move(delta), {}, {}); }),
            "injected failure after the call took effect");

  EXPECT_TRUE(chat.deleted().empty());
  EXPECT_EQ(chat.documents_named(kSegmentPrefix).size(), 1U);
  EXPECT_EQ(open_vault(chat)->state().files().size(), 205U);
  commit_names(*vault, "next/", 1);
  EXPECT_EQ(vault->state().files().size(), 206U);
  EXPECT_EQ(open_vault(chat)->state().files().size(), 206U);
}

/// Commits 1200 long names: about 120 KiB of catalog, three segments of at most 48 KiB.
void commit_big(Vault& vault) {
  Delta delta = empty_delta(vault);
  add_names(delta, "big/", 1200);
  vault.commit(std::move(delta), {}, {});
}

TEST(CommitFailure, ARefusedSegmentUploadDeletesTheSegmentsItSent) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  commit_names(*vault, "first/", 5);
  const Bytes root_before = root_bytes(chat);
  chat.fail(Call::kSend, 1);

  EXPECT_EQ(error_of<VaultError>([&] { commit_big(*vault); }), "injected failure");

  EXPECT_EQ(chat.deleted().size(), 1U);
  EXPECT_TRUE(chat.documents_named(kSegmentPrefix).empty());
  EXPECT_EQ(chat.calls(Call::kReplace), 1U);
  EXPECT_EQ(root_bytes(chat), root_before);
  EXPECT_EQ(vault->state().files().size(), 5U);
}

TEST(CommitFailure, TheCommitAfterARefusedSegmentUploadSucceeds) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  commit_names(*vault, "first/", 5);
  chat.fail(Call::kSend, 1);
  EXPECT_THROW(commit_big(*vault), VaultError);

  commit_big(*vault);

  EXPECT_EQ(chat.documents_named(kSegmentPrefix).size(), 3U);
  EXPECT_EQ(vault->state().files().size(), 1205U);
  expect_same_state(vault->state(), open_vault(chat)->state());
}

TEST(CommitFailure, AStopRequestedBeforeTheCommitLeavesTheRootUntouched) {
  FakeTransport chat;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  const Bytes root_before = root_bytes(chat);
  const std::stop_source stop;
  stop.request_stop();
  Delta delta = empty_delta(*vault);
  add_names(delta, "x/", 1);
  bool ran = false;

  EXPECT_EQ(
      error_of<CancelledError>([&] { vault->commit(std::move(delta), {}, stop.get_token(), [&] { ran = true; }); }),
      "interrupted");

  EXPECT_FALSE(ran);
  EXPECT_EQ(chat.calls(Call::kReplace), 0U);
  EXPECT_EQ(root_bytes(chat), root_before);
  EXPECT_TRUE(vault->state().files().empty());
}

TEST(CommitFailure, BeforeRootWriteRunsOnceJustBeforeTheEdit) {
  FakeTransport chat(kSmallLimit);
  const std::unique_ptr<Vault> vault = create_vault(chat);
  int runs = 0;
  std::size_t replaces_seen = 0;
  std::size_t segments_seen = 0;
  Delta delta = empty_delta(*vault);
  add_names(delta, "x/", 200);

  vault->commit(std::move(delta), {}, {}, [&] {
    ++runs;
    replaces_seen = chat.calls(Call::kReplace);
    segments_seen = chat.documents_named(kSegmentPrefix).size();
  });

  EXPECT_EQ(runs, 1);
  EXPECT_EQ(replaces_seen, 0U);
  EXPECT_EQ(segments_seen, 1U);
  EXPECT_EQ(chat.calls(Call::kReplace), 1U);
}

TEST(CommitFailure, BeforeRootWriteDoesNotRunWhenAChecksFails) {
  FakeTransport chat;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  bool ran = false;
  const CommitChecks checks{.absent = {}, .present = {"missing"}};

  EXPECT_EQ(error_of<VaultError>([&] { vault->commit(empty_delta(*vault), checks, {}, [&] { ran = true; }); }),
            "'missing' is not in the vault");
  EXPECT_FALSE(ran);
  EXPECT_EQ(chat.calls(Call::kReplace), 0U);
}

// has_chunk.

ChunkId test_chunk(std::uint32_t i) {
  ChunkId id{};
  id.fill(static_cast<std::uint8_t>(i + 1));
  return id;
}

/// Makes `count` commits, the i-th adding one pack holding test_chunk(i).
void commit_chunks(Vault& vault, std::uint32_t count) {
  for (std::uint32_t i = 0; i < count; ++i) {
    Delta delta = empty_delta(vault);
    delta.packs.push_back(PackRef{std::int64_t{1000} + i, "pack-" + std::to_string(i), 100, 0});
    delta.blobs.emplace_back(test_chunk(i), BlobLoc{i, 0, 100, 72, 0});
    vault.commit(std::move(delta), {}, {});
  }
}

/// Polls has_chunk() until `done`. Commits are applied in order, so the chunks seen stored
/// must form a growing prefix. @return Whether they did, and no unknown chunk ever showed up.
bool chunks_grow_as_a_prefix(const Vault& vault, const std::atomic<bool>& done, std::uint32_t count) {
  ChunkId unknown{};
  unknown.fill(0xFF);
  std::uint32_t seen = 0;
  bool consistent = true;
  while (!done) {
    while (seen < count && vault.has_chunk(test_chunk(seen))) {
      ++seen;
    }
    for (std::uint32_t i = 0; i < seen; ++i) {
      consistent = consistent && vault.has_chunk(test_chunk(i));
    }
    consistent = consistent && !vault.has_chunk(unknown);
  }
  return consistent;
}

TEST(HasChunk, AnswersWhileAnotherThreadCommits) {
  constexpr std::uint32_t kCommits = 40;
  FakeTransport chat;
  const std::unique_ptr<Vault> vault = create_vault(chat);
  std::atomic<bool> done{false};

  std::thread writer([&] {
    commit_chunks(*vault, kCommits);
    done = true;
  });
  const bool consistent = chunks_grow_as_a_prefix(*vault, done, kCommits);
  writer.join();

  EXPECT_TRUE(consistent);
  for (std::uint32_t i = 0; i < kCommits; ++i) {
    EXPECT_TRUE(vault->has_chunk(test_chunk(i))) << i;
  }
}

}  // namespace
}  // namespace tgvault
