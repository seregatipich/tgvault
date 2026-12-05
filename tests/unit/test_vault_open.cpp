// Vault::create and Vault::open: the pinned root, option checks, open errors and the catalog cache.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/cache.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/formats.hpp>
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
using testing::random_bytes;
using testing::TempDir;

constexpr std::string_view kPassphrase = "correct horse";
constexpr std::string_view kRootCaption =
    "tgvault: the root of this vault. Keep this message pinned and never delete it.";
constexpr ChunkParams kSmallChunks{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
/// A document limit small enough that a few commits flush the tail into segments.
constexpr std::uint64_t kSmallLimit = std::uint64_t{64} << 10U;
/// Offset of a byte inside the sealed body of a root (behind its 22-byte clear header).
constexpr std::size_t kRootBodyOffset = 40;

Vault::CreateOptions create_options() {
  return {.scrypt_log_n = 10, .chunk_params = kSmallChunks};
}

EngineOptions engine_options() {
  EngineOptions options;
  options.pack_size = std::uint64_t{32} << 10U;
  options.uploads = 2;
  options.downloads = 2;
  options.threads = 2;
  options.zstd_level = 1;
  return options;
}

std::unique_ptr<Vault> create_vault(FakeTransport& chat, const CatalogCache* cache = nullptr) {
  return Vault::create(chat, kPassphrase, create_options(), engine_options(), cache, {});
}

std::unique_ptr<Vault> open_vault(FakeTransport& chat, const CatalogCache* cache = nullptr) {
  return Vault::open(chat, kPassphrase, engine_options(), cache, {});
}

/// Stores `data` as `name` through put().
void put_bytes(Vault& vault, const TempDir& dir, const std::string& name, ByteView data) {
  const std::filesystem::path path = dir / ("in/" + name);
  testing::write_file(path, data);
  const std::int64_t mtime_ns = 1'700'000'000'000'000'000;
  testing::set_mtime(path, mtime_ns);
  std::vector<PutFile> files{PutFile{path, name, data.size(), mtime_ns, 0644}};
  TransferProgress progress;
  const PutReport report = vault.put(std::move(files), false, progress, {});
  ASSERT_TRUE(report.failures.empty());
}

/// Commits copies of `base` under `count` long names, enough to push a small tail into a segment.
void commit_copies(Vault& vault, const FileEntry& base, const std::string& prefix, std::size_t count) {
  Delta delta;
  delta.first_pack = static_cast<std::uint32_t>(vault.state().packs().size());
  for (std::size_t i = 0; i < count; ++i) {
    FileEntry entry = base;
    entry.name = prefix + std::string(80, 'n') + std::to_string(i);
    delta.files.emplace(entry.name, std::move(entry));
  }
  vault.commit(std::move(delta), {}, {});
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

/// A copy of `data` with one bit flipped at `offset`.
Bytes flipped(ByteView data, std::size_t offset) {
  Bytes out(data.begin(), data.end());
  out.at(offset) = static_cast<std::uint8_t>(out.at(offset) ^ 0x01U);
  return out;
}

std::string unique_id(const FakeMessage& message) {
  return "unique-" + message.file_id;
}

/// A vault in a chat with a small document limit, holding one real file and at least one segment.
struct SegmentedVault {
  TempDir dir;
  FakeTransport chat{kSmallLimit};
  CatalogCache cache{dir / "cache"};
  std::unique_ptr<Vault> vault;

  SegmentedVault() {
    vault = create_vault(chat, &cache);
    put_bytes(*vault, dir, "base", random_bytes(20'000, 1));
    const FileEntry base = *vault->state().file("base");
    commit_copies(*vault, base, "a/", 150);
    commit_copies(*vault, base, "b/", 150);
  }

  [[nodiscard]] std::vector<FakeMessage> segments() const { return chat.documents_named("tgvault-segment-"); }
};

TEST(Create, PinsAnEmptyRootWithTheKeepPinnedCaption) {
  FakeTransport chat;
  const std::unique_ptr<Vault> vault = create_vault(chat);

  const std::vector<FakeMessage> messages = chat.messages();
  ASSERT_EQ(messages.size(), 1U);
  EXPECT_EQ(messages[0].file_name, "tgvault-root.bin");
  EXPECT_EQ(messages[0].caption, kRootCaption);
  EXPECT_EQ(chat.pinned_id(), messages[0].id);
  EXPECT_TRUE(vault->state().files().empty());
  EXPECT_TRUE(vault->state().packs().empty());
  EXPECT_EQ(vault->state().chunk_count(), 0U);
  EXPECT_EQ(vault->chunk_params(), kSmallChunks);
}

TEST(Create, RefusesAChatWhoseLatestPinIsAVaultRoot) {
  FakeTransport chat;
  create_vault(chat);
  const std::int64_t root_id = pinned_id(chat);

  EXPECT_EQ(error_of<VaultError>([&] { create_vault(chat); }),
            "this chat already holds a vault (pinned message " + std::to_string(root_id) + ")");
  EXPECT_EQ(chat.messages().size(), 1U);
}

TEST(Create, AcceptsAChatWhoseLatestPinIsAnotherDocument) {
  FakeTransport chat;
  chat.post("photo.jpg", random_bytes(100, 2), true);

  const std::unique_ptr<Vault> vault = create_vault(chat);

  EXPECT_EQ(chat.pinned_id(), chat.documents_named("tgvault-root.bin").at(0).id);
}

TEST(Create, RejectsAPackSizeAboveTheDocumentLimit) {
  FakeTransport chat(std::uint64_t{20} << 10U);
  EngineOptions options = engine_options();
  options.pack_size = (std::uint64_t{20} << 10U) + 1;

  EXPECT_EQ(error_of<VaultError>([&] { Vault::create(chat, kPassphrase, create_options(), options, nullptr, {}); }),
            "the pack size exceeds what this Bot API server lets a bot download back");
  EXPECT_EQ(chat.calls(Call::kSend), 0U);
}

TEST(Create, RejectsAPackSizeBelowTheSmallestPack) {
  FakeTransport chat;
  EngineOptions options = engine_options();
  const std::uint64_t smallest = kPackHeader.size() + kSmallChunks.max_size + kSealOverhead;
  ASSERT_EQ(smallest, 16417U);
  options.pack_size = smallest - 1;

  EXPECT_EQ(error_of<VaultError>([&] { Vault::create(chat, kPassphrase, create_options(), options, nullptr, {}); }),
            "the pack size must be at least 16417 bytes for this vault");
  EXPECT_EQ(chat.calls(Call::kSend), 0U);

  options.pack_size = smallest;
  EXPECT_NO_THROW(Vault::create(chat, kPassphrase, create_options(), options, nullptr, {}));
}

TEST(Open, ChecksThePackSizeAgainstTheVaultsChunkParams) {
  FakeTransport chat;
  create_vault(chat);
  EngineOptions options = engine_options();
  options.pack_size = 16416;

  EXPECT_EQ(error_of<VaultError>([&] { Vault::open(chat, kPassphrase, options, nullptr, {}); }),
            "the pack size must be at least 16417 bytes for this vault");
}

TEST(Open, FailsInAChatWithoutPin) {
  FakeTransport chat;
  chat.post("root.bin", random_bytes(100, 3), false);

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat); }),
            "this chat has no vault: run `tgvault init` first, or pin the vault root again");
}

TEST(Open, FailsWhenANewerForeignDocumentIsPinned) {
  FakeTransport chat;
  create_vault(chat);
  chat.post("photo.jpg", random_bytes(100, 4), true);

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat); }),
            "the chat's latest pinned message is not the vault root: unpin newer messages, or run `tgvault init` "
            "for a new vault");
}

TEST(Open, FailsWhenATextMessageIsPinned) {
  FakeTransport chat;
  create_vault(chat);
  chat.post("", {}, true);

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat); }),
            "the chat's latest pinned message is not the vault root: unpin newer messages, or run `tgvault init` "
            "for a new vault");
}

TEST(Open, SucceedsAgainOnceTheForeignPinIsRemoved) {
  FakeTransport chat;
  create_vault(chat);
  const std::int64_t foreign = chat.post("photo.jpg", random_bytes(100, 5), true);
  chat.unpin(foreign);

  EXPECT_NO_THROW(open_vault(chat));
}

TEST(Open, RejectsAWrongPassphrase) {
  FakeTransport chat;
  create_vault(chat);

  EXPECT_EQ(error_of<IntegrityError>([&] { Vault::open(chat, "wrong", engine_options(), nullptr, {}); }),
            "cannot decrypt the vault root: wrong passphrase or damaged data");
}

TEST(Open, RejectsAWrongPassphraseWithACache) {
  const TempDir dir;
  const CatalogCache cache(dir / "cache");
  FakeTransport chat;
  create_vault(chat, &cache);

  EXPECT_EQ(error_of<IntegrityError>([&] { Vault::open(chat, "wrong", engine_options(), &cache, {}); }),
            "cannot decrypt the vault root: wrong passphrase or damaged data");
}

TEST(Open, ReopenedVaultHasTheWritersState) {
  const TempDir dir;
  FakeTransport chat;
  const std::unique_ptr<Vault> writer = create_vault(chat);
  put_bytes(*writer, dir, "one", random_bytes(30'000, 6));
  put_bytes(*writer, dir, "dir/two", random_bytes(5'000, 7));

  const std::unique_ptr<Vault> reader = open_vault(chat);

  ASSERT_EQ(reader->state().files().size(), 2U);
  expect_same_state(writer->state(), reader->state());
  EXPECT_EQ(reader->chunk_params(), kSmallChunks);
  EXPECT_EQ(reader->keys().salt(), writer->keys().salt());
}

TEST(Open, RebuildsAStateKeptInSegments) {
  SegmentedVault segmented;
  ASSERT_FALSE(segmented.segments().empty());

  const std::unique_ptr<Vault> reader = Vault::open(segmented.chat, kPassphrase, engine_options(), nullptr, {});

  expect_same_state(segmented.vault->state(), reader->state());
}

TEST(Cache, SecondOpenDownloadsNothingWhenTheRootDidNotChange) {
  SegmentedVault segmented;
  ASSERT_FALSE(segmented.segments().empty());
  open_vault(segmented.chat, &segmented.cache);
  segmented.chat.reset_counters();

  const std::unique_ptr<Vault> reader = open_vault(segmented.chat, &segmented.cache);

  EXPECT_EQ(segmented.chat.calls(Call::kFetch), 0U);
  EXPECT_EQ(segmented.chat.calls(Call::kPinned), 1U);
  expect_same_state(segmented.vault->state(), reader->state());
}

TEST(Cache, OpenWithAnEmptyCacheFillsIt) {
  SegmentedVault segmented;
  const TempDir other;
  const CatalogCache fresh(other / "cache");
  open_vault(segmented.chat, &fresh);
  EXPECT_GT(segmented.chat.calls(Call::kFetch), 0U);
  segmented.chat.reset_counters();

  open_vault(segmented.chat, &fresh);

  EXPECT_EQ(segmented.chat.calls(Call::kFetch), 0U);
}

TEST(Cache, GarbageCachedRootIsIgnoredAndRefetched) {
  SegmentedVault segmented;
  const FakeMessage root = message_at(segmented.chat, pinned_id(segmented.chat));
  segmented.cache.store(unique_id(root), random_bytes(root.data.size(), 8));
  segmented.chat.reset_counters();

  const std::unique_ptr<Vault> reader = open_vault(segmented.chat, &segmented.cache);

  expect_same_state(segmented.vault->state(), reader->state());
  EXPECT_EQ(segmented.cache.load(unique_id(root)), root.data);
}

TEST(Cache, CachedRootOfAnotherSizeIsRefetched) {
  SegmentedVault segmented;
  const FakeMessage root = message_at(segmented.chat, pinned_id(segmented.chat));
  segmented.cache.store(unique_id(root), random_bytes(10, 9));
  segmented.chat.reset_counters();

  const std::unique_ptr<Vault> reader = open_vault(segmented.chat, &segmented.cache);

  expect_same_state(segmented.vault->state(), reader->state());
  EXPECT_EQ(segmented.chat.fetched_bytes(), root.data.size());
}

TEST(Cache, DamagedCachedRootIsRefetched) {
  SegmentedVault segmented;
  const FakeMessage root = message_at(segmented.chat, pinned_id(segmented.chat));
  segmented.cache.store(unique_id(root), flipped(root.data, kRootBodyOffset));
  segmented.chat.reset_counters();

  const std::unique_ptr<Vault> reader = open_vault(segmented.chat, &segmented.cache);

  expect_same_state(segmented.vault->state(), reader->state());
  EXPECT_EQ(segmented.chat.fetched_bytes(), root.data.size());
  EXPECT_EQ(segmented.cache.load(unique_id(root)), root.data);
}

TEST(Cache, DamagedCachedSegmentIsRefetched) {
  SegmentedVault segmented;
  const FakeMessage segment = segmented.segments().at(0);
  segmented.cache.store(unique_id(segment), flipped(segment.data, segment.data.size() / 2));
  segmented.chat.reset_counters();

  const std::unique_ptr<Vault> reader = open_vault(segmented.chat, &segmented.cache);

  expect_same_state(segmented.vault->state(), reader->state());
  EXPECT_EQ(segmented.chat.fetched_bytes(), segment.data.size());
  EXPECT_EQ(segmented.cache.load(unique_id(segment)), segment.data);
}

TEST(Cache, DamagedRootInTheChatFails) {
  SegmentedVault segmented;
  segmented.chat.damage(pinned_id(segmented.chat), kRootBodyOffset);
  const TempDir other;
  const CatalogCache fresh(other / "cache");

  EXPECT_EQ(error_of<IntegrityError>([&] { open_vault(segmented.chat); }),
            "cannot decrypt the vault root: wrong passphrase or damaged data");
  EXPECT_EQ(error_of<IntegrityError>([&] { open_vault(segmented.chat, &fresh); }),
            "cannot decrypt the vault root: wrong passphrase or damaged data");
}

TEST(Cache, GarbageRootInTheChatFailsWithOrWithoutACache) {
  SegmentedVault segmented;
  const std::int64_t root_id = pinned_id(segmented.chat);
  segmented.chat.overwrite(root_id, random_bytes(message_at(segmented.chat, root_id).data.size(), 10));

  EXPECT_EQ(error_of<IntegrityError>([&] { open_vault(segmented.chat); }),
            "the pinned document is not a tgvault root of this version");
  EXPECT_EQ(error_of<IntegrityError>([&] { open_vault(segmented.chat, &segmented.cache); }),
            "the pinned document is not a tgvault root of this version");
}

TEST(Cache, DamagedSegmentInTheChatFails) {
  SegmentedVault segmented;
  const FakeMessage segment = segmented.segments().at(0);
  segmented.chat.damage(segment.id, segment.data.size() / 2);
  const TempDir other;
  const CatalogCache fresh(other / "cache");

  EXPECT_FALSE(error_of<IntegrityError>([&] { open_vault(segmented.chat); }).empty());
  EXPECT_FALSE(error_of<IntegrityError>([&] { open_vault(segmented.chat, &fresh); }).empty());
}

}  // namespace
}  // namespace tgvault
