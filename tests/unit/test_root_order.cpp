// Root generations: a stale pinned root is read again, an older one is refused, two roots of one
// generation report a lost update, and the cache's root mark carries this across runs.

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/cache.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/vault.hpp>

#include "fake_transport.hpp"
#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::Call;
using testing::error_of;
using testing::FakeMessage;
using testing::FakeTransport;
using testing::TempDir;

constexpr std::string_view kPassphrase = "correct horse";
constexpr ChunkParams kSmallChunks{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
/// getChat calls of a refused root: the first read and one after each of the three pauses.
constexpr std::size_t kReadsOfAnOlderRoot = 4;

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

std::unique_ptr<Vault> open_vault(FakeTransport& chat, const CatalogCache* cache = nullptr) {
  return Vault::open(chat, kPassphrase, engine_options(), cache, {});
}

/// Commits one empty file `name`; `before_root_write` as in Vault::commit.
void commit_name(Vault& vault, const std::string& name, const std::function<void()>& before_root_write = {}) {
  Delta delta;
  delta.first_pack = static_cast<std::uint32_t>(vault.state().packs().size());
  FileEntry entry;
  entry.name = name;
  entry.mode = 0644;
  delta.files.emplace(name, std::move(entry));
  vault.commit(std::move(delta), {}, {}, before_root_write);
}

std::vector<std::string> names_of(const State& state) {
  std::vector<std::string> names;
  names.reserve(state.files().size());
  for (const auto& [name, entry] : state.files()) {
    names.push_back(name);
  }
  return names;
}

/// The chat's pinned root message as it is now.
FakeMessage root_message(const FakeTransport& chat) {
  const std::optional<std::int64_t> id = chat.pinned_id();
  std::optional<FakeMessage> message = id ? chat.message(*id) : std::nullopt;
  if (!message) {
    throw std::runtime_error("no pinned root");
  }
  return std::move(*message);
}

std::string rollback_message(std::uint64_t seen, std::uint64_t pinned, std::string_view outcome) {
  return "the vault root went back from generation " + std::to_string(seen) + " to " + std::to_string(pinned) +
         ": Telegram may still be showing an older root, or an older copy was pinned or written back, or another "
         "tgvault process overwrote newer changes; " +
         std::string(outcome) + ". Retry in a minute";
}

/// rollback_message() of an open with a cache, which ends with how to go back on purpose.
std::string open_rollback_message(std::uint64_t seen, std::uint64_t pinned, const CatalogCache& cache) {
  return rollback_message(seen, pinned, "nothing was changed") +
         "; if the root stays older and that older catalog is what you want, delete " + cache.dir().string() +
         " and retry";
}

/// A vault whose root went through generation 1 (file "a") and generation 2 ("a" and "b"),
/// committed by a writer without a cache.
class TwoGenerations : public ::testing::Test {
 public:
  void SetUp() override {
    writer_ = create_vault(chat_);
    commit_name(*writer_, "a");
    first_ = root_message(chat_);
    commit_name(*writer_, "b");
    second_ = root_message(chat_);
  }

  /// Edits the root back to the bytes of generation 1, as another bot holding the token could.
  void write_back_first() { chat_.overwrite(first_.id, first_.data); }

  /// Makes the root show generation 1 until the `heal_at`-th getChat call, which shows
  /// generation 2 again: Telegram serving a stale pinned message for a moment.
  void serve_first_until(std::size_t heal_at) {
    chat_.point_at(first_.id, first_.file_id);
    chat_.set_hook(Call::kPinned, [this, heal_at](std::size_t n) {
      if (n == heal_at) {
        chat_.point_at(second_.id, second_.file_id);
      }
    });
  }

  FakeTransport chat_;
  std::unique_ptr<Vault> writer_;
  FakeMessage first_;
  FakeMessage second_;
  TempDir dir_;
  CatalogCache cache_{dir_ / "cache"};
};

// Refresh before a commit.

TEST_F(TwoGenerations, CommitReadsAStaleRootAgainUntilItsOwnShows) {
  serve_first_until(2);
  chat_.reset_counters();

  commit_name(*writer_, "c");

  EXPECT_EQ(chat_.calls(Call::kPinned), 2U);
  EXPECT_EQ(names_of(open_vault(chat_)->state()), (std::vector<std::string>{"a", "b", "c"}));
}

TEST_F(TwoGenerations, CommitOnAnOlderRootThatStaysPinnedIsRefused) {
  write_back_first();
  chat_.reset_counters();

  EXPECT_EQ(error_of<VaultError>([&] { commit_name(*writer_, "c"); }),
            rollback_message(2, 1, "nothing more was committed"));

  EXPECT_EQ(chat_.calls(Call::kPinned), kReadsOfAnOlderRoot);
  EXPECT_EQ(chat_.calls(Call::kSend), 0U);
  EXPECT_EQ(chat_.calls(Call::kReplace), 0U);
  EXPECT_EQ(root_message(chat_).data, first_.data);
  EXPECT_EQ(names_of(writer_->state()), (std::vector<std::string>{"a", "b"}));
}

TEST(LostUpdate, AnotherRootOfTheSameGenerationStopsTheNextCommit) {
  FakeTransport chat;
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat);
  const std::unique_ptr<Vault> b = open_vault(chat);
  // b read generation 0, then a committed generation 1, then b's edit replaced it.
  commit_name(*b, "from-b", [&] { commit_name(*a, "from-a"); });
  chat.reset_counters();

  EXPECT_EQ(error_of<VaultError>([&] { commit_name(*a, "next"); }),
            "another tgvault process changed this vault at the same time and one of the two changes was lost (two "
            "different roots of generation 1); nothing more was committed: check `tgvault ls` and run the command "
            "again");

  EXPECT_EQ(chat.calls(Call::kReplace), 0U);
  EXPECT_EQ(names_of(open_vault(chat)->state()), (std::vector<std::string>{"from-b"}));
}

TEST(LostUpdate, TheErrorMakesTheSurvivingRootTheMark) {
  FakeTransport chat;
  const TempDir dir;
  const CatalogCache cache(dir / "cache");
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat, &cache);
  const std::unique_ptr<Vault> b = open_vault(chat);
  commit_name(*b, "from-b", [&] { commit_name(*a, "from-a"); });
  EXPECT_THROW(commit_name(*a, "next"), VaultError);

  const std::unique_ptr<Vault> reopened = open_vault(chat, &cache);

  EXPECT_EQ(reopened->warning(), "");
  EXPECT_EQ(names_of(reopened->state()), (std::vector<std::string>{"from-b"}));
}

// Open against the cache's root mark.

TEST_F(TwoGenerations, OpenRefusesARootOlderThanTheOneItRead) {
  open_vault(chat_, &cache_);
  write_back_first();
  chat_.reset_counters();

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat_, &cache_); }), open_rollback_message(2, 1, cache_));
  EXPECT_EQ(chat_.calls(Call::kPinned), kReadsOfAnOlderRoot);
}

TEST_F(TwoGenerations, OpenRefusesARootOlderThanTheOneItCommitted) {
  const std::unique_ptr<Vault> vault = open_vault(chat_, &cache_);
  commit_name(*vault, "c");
  // The open above marked generation 2; only the commit can have marked generation 3.
  chat_.overwrite(second_.id, second_.data);

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat_, &cache_); }), open_rollback_message(3, 2, cache_));
}

TEST_F(TwoGenerations, OpenAcceptsTheOlderRootOnceTheCacheIsDeleted) {
  open_vault(chat_, &cache_);
  write_back_first();
  std::filesystem::remove_all(cache_.dir());

  const std::unique_ptr<Vault> vault = open_vault(chat_, &cache_);

  EXPECT_EQ(names_of(vault->state()), (std::vector<std::string>{"a"}));
  EXPECT_EQ(vault->warning(), "");
}

TEST_F(TwoGenerations, OpenReadsAStaleRootAgainUntilTheMarkedOneShows) {
  open_vault(chat_, &cache_);
  serve_first_until(3);
  chat_.reset_counters();

  const std::unique_ptr<Vault> vault = open_vault(chat_, &cache_);

  EXPECT_EQ(chat_.calls(Call::kPinned), 3U);
  EXPECT_EQ(names_of(vault->state()), (std::vector<std::string>{"a", "b"}));
  EXPECT_EQ(vault->warning(), "");
}

TEST_F(TwoGenerations, OpenOfANewerRootMovesTheMarkOn) {
  open_vault(chat_, &cache_);
  commit_name(*writer_, "c");
  const std::unique_ptr<Vault> reopened = open_vault(chat_, &cache_);
  ASSERT_EQ(reopened->warning(), "");
  chat_.overwrite(second_.id, second_.data);

  EXPECT_EQ(error_of<VaultError>([&] { open_vault(chat_, &cache_); }), open_rollback_message(3, 2, cache_));
}

TEST(OpenMark, WarnsOnceWhenTheMarkedRootWasReplacedByAnotherOfItsGeneration) {
  FakeTransport chat;
  const TempDir dir;
  const CatalogCache cache(dir / "cache");
  create_vault(chat);
  const std::unique_ptr<Vault> a = open_vault(chat, &cache);
  const std::unique_ptr<Vault> b = open_vault(chat);
  commit_name(*b, "from-b", [&] { commit_name(*a, "from-a"); });

  const std::unique_ptr<Vault> first = open_vault(chat, &cache);
  const std::unique_ptr<Vault> second = open_vault(chat, &cache);

  EXPECT_EQ(first->warning(),
            "the vault root of generation 1 is not the one this computer saw: two tgvault processes changed the "
            "vault at the same time and one change was lost; check `tgvault ls`");
  EXPECT_EQ(names_of(first->state()), (std::vector<std::string>{"from-b"}));
  EXPECT_EQ(second->warning(), "");
}

TEST(OpenMark, TheMarkOfAnotherVaultInTheChatDoesNotApply) {
  FakeTransport chat;
  const TempDir dir;
  const CatalogCache cache(dir / "cache");
  const std::unique_ptr<Vault> old_vault = create_vault(chat);
  commit_name(*old_vault, "old");
  open_vault(chat, &cache);
  chat.unpin(root_message(chat).id);
  create_vault(chat);

  const std::unique_ptr<Vault> vault = open_vault(chat, &cache);

  EXPECT_TRUE(vault->state().files().empty());
  EXPECT_EQ(vault->warning(), "");
}

}  // namespace
}  // namespace tgvault
