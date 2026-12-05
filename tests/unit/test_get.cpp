// Vault::get: the restore pipeline over the in-memory chat. Round trips of every file shape,
// progress, destination checks, damaged packs, Range planning, shared chunks, download
// concurrency and batches under a low descriptor limit.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <sys/stat.h>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/files.hpp>
#include <tgvault/formats.hpp>
#include <tgvault/vault.hpp>

#include "fake_transport.hpp"
#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::Call;
using testing::error_of;
using testing::FakeTransport;
using testing::random_bytes;
using testing::read_file;
using testing::set_mtime;
using testing::TempDir;
using testing::write_file;

constexpr std::string_view kPassphrase = "correct horse battery staple";
constexpr ChunkParams kChunks{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
constexpr std::uint64_t kSmallPack = std::uint64_t{32} << 10U;
constexpr std::uint64_t kLargePack = std::uint64_t{1} << 20U;
constexpr std::int64_t kMtime = 1'700'000'000'123'456'789;
constexpr std::uint32_t kMode = 0640;
constexpr std::uint32_t kPermissionBits = 07777;

EngineOptions engine(std::uint64_t pack_size = kSmallPack) {
  return {.pack_size = pack_size, .uploads = 2, .downloads = 2, .threads = 2, .zstd_level = 3, .checkpoint_packs = 32};
}

std::int64_t mtime_of(const std::filesystem::path& path) {
  struct stat info {};
  if (::stat(path.c_str(), &info) != 0) {
    throw std::runtime_error("cannot stat " + path.string());
  }
  return static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1'000'000'000 + info.st_mtim.tv_nsec;
}

std::uint32_t mode_of(const std::filesystem::path& path) {
  struct stat info {};
  if (::stat(path.c_str(), &info) != 0) {
    throw std::runtime_error("cannot stat " + path.string());
  }
  return static_cast<std::uint32_t>(info.st_mode) & kPermissionBits;
}

/// Whether `dir` holds a leftover temporary file of a restore.
bool has_part_file(const std::filesystem::path& dir) {
  return std::ranges::any_of(std::filesystem::recursive_directory_iterator(dir),
                             [](const std::filesystem::directory_entry& entry) {
                               return entry.path().filename().string().ends_with(kPartSuffix);
                             });
}

/// A vault in a fake chat, a directory for source files and one for restored files.
class Bench {
 public:
  explicit Bench(const EngineOptions& options = engine())
      : vault_(Vault::create(chat_, kPassphrase, {.scrypt_log_n = 10, .chunk_params = kChunks}, options, nullptr, {})) {
  }

  [[nodiscard]] FakeTransport& chat() noexcept { return chat_; }
  [[nodiscard]] Vault& vault() const noexcept { return *vault_; }
  [[nodiscard]] std::filesystem::path out(std::string_view name) const { return out_ / name; }
  [[nodiscard]] const std::filesystem::path& out_dir() const noexcept { return out_.path(); }

  /// Stores `files` (name, content) in one put, each with mode kMode and mtime kMtime.
  PutReport store(const std::vector<std::pair<std::string, Bytes>>& files) {
    std::vector<PutFile> puts;
    for (const auto& [name, data] : files) {
      const std::filesystem::path where = src_ / name;
      write_file(where, data);
      std::filesystem::permissions(where, static_cast<std::filesystem::perms>(kMode));
      set_mtime(where, kMtime);
      puts.push_back({where, name, data.size(), kMtime, kMode});
    }
    TransferProgress progress;
    return vault_->put(std::move(puts), false, progress, {});
  }

  [[nodiscard]] const FileEntry& entry(std::string_view name) const {
    const FileEntry* found = vault_->state().file(name);
    if (found == nullptr) {
      throw std::runtime_error("not stored: " + std::string(name));
    }
    return *found;
  }

  /// Restores `names` into the output directory under the same names.
  void get(const std::vector<std::string>& names, bool overwrite = false) {
    TransferProgress progress;
    get(names, overwrite, progress);
  }

  void get(const std::vector<std::string>& names, bool overwrite, TransferProgress& progress) {
    std::vector<GetTarget> targets;
    targets.reserve(names.size());
    for (const std::string& name : names) {
      targets.push_back({&entry(name), out(name)});
    }
    vault_->get(targets, overwrite, progress, {});
  }

  /// The pack that holds the first chunk of `name`.
  [[nodiscard]] const PackRef& pack_of(std::string_view name) const {
    const FileEntry& file = entry(name);
    return vault_->state().packs().at(vault_->state().find(file.chunks.at(0))->pack);
  }

 private:
  FakeTransport chat_;
  TempDir src_;
  TempDir out_;
  std::unique_ptr<Vault> vault_;
};

class RoundTrip : public ::testing::TestWithParam<std::size_t> {};

TEST_P(RoundTrip, RestoresBytesModeAndMtime) {
  Bench bench;
  const Bytes data = random_bytes(GetParam(), GetParam() + 1);
  bench.store({{"dir/file", data}});
  bench.chat().reset_counters();

  bench.get({"dir/file"});

  EXPECT_EQ(read_file(bench.out("dir/file")), data);
  EXPECT_EQ(mode_of(bench.out("dir/file")), kMode);
  EXPECT_EQ(mtime_of(bench.out("dir/file")), kMtime);
  EXPECT_FALSE(has_part_file(bench.out_dir()));
  EXPECT_EQ(bench.chat().calls(Call::kFetch), bench.vault().state().packs().size());
}

// Empty, one byte, below the minimum chunk, exactly the maximum chunk, many chunks in one
// pack, and many packs.
INSTANTIATE_TEST_SUITE_P(Sizes, RoundTrip,
                         ::testing::Values(std::size_t{0}, std::size_t{1}, std::size_t{1000},
                                           std::size_t{kChunks.max_size}, std::size_t{25'000}, std::size_t{300'000}));

TEST(RoundTripShape, ManyChunksAndManyPacks) {
  Bench bench;
  bench.store({{"one-pack", random_bytes(25'000, 1)}, {"many-packs", random_bytes(300'000, 2)}});
  const State& state = bench.vault().state();

  EXPECT_GT(bench.entry("one-pack").chunks.size(), 1U);
  EXPECT_GT(bench.entry("many-packs").chunks.size(), 10U);
  EXPECT_GT(state.packs().size(), 5U);
}

TEST(Progress, CountsRestoredAndDownloadedBytes) {
  Bench bench;
  const Bytes first = random_bytes(60'000, 3);
  const Bytes second = random_bytes(9'000, 4);
  bench.store({{"first", first}, {"second", second}});
  bench.chat().reset_counters();
  TransferProgress progress;

  bench.get({"first", "second"}, false, progress);

  EXPECT_EQ(progress.total.load(), first.size() + second.size());
  EXPECT_EQ(progress.done.load(), first.size() + second.size());
  EXPECT_EQ(progress.network.load(), bench.chat().fetched_bytes());
  EXPECT_EQ(read_file(bench.out("second")), second);
}

TEST(Destination, ExistingFileFailsBeforeAnythingIsFetched) {
  Bench bench;
  bench.store({{"a", random_bytes(5'000, 5)}, {"b", random_bytes(5'000, 6)}});
  const Bytes local = random_bytes(10, 7);
  write_file(bench.out("b"), local);
  bench.chat().reset_counters();

  const std::string message = error_of<VaultError>([&] { bench.get({"a", "b"}); });

  EXPECT_EQ(message, bench.out("b").string() + " already exists; pass --overwrite to replace it");
  EXPECT_EQ(bench.chat().fetched_bytes(), 0U);
  EXPECT_EQ(bench.chat().calls(Call::kFetch), 0U);
  EXPECT_FALSE(std::filesystem::exists(bench.out("a")));
  EXPECT_EQ(read_file(bench.out("b")), local);
}

TEST(Destination, OverwriteReplacesAnExistingFile) {
  Bench bench;
  const Bytes data = random_bytes(5'000, 8);
  bench.store({{"a", data}});
  write_file(bench.out("a"), random_bytes(10, 9));

  bench.get({"a"}, true);

  EXPECT_EQ(read_file(bench.out("a")), data);
  EXPECT_EQ(mtime_of(bench.out("a")), kMtime);
  EXPECT_FALSE(has_part_file(bench.out_dir()));
}

TEST(Destination, DirectoryFailsEvenWithOverwrite) {
  Bench bench;
  bench.store({{"a", random_bytes(5'000, 10)}});
  std::filesystem::create_directories(bench.out("a"));
  bench.chat().reset_counters();

  const std::string message = error_of<VaultError>([&] { bench.get({"a"}, true); });

  EXPECT_EQ(message, bench.out("a").string() + " is a directory");
  EXPECT_EQ(bench.chat().fetched_bytes(), 0U);
  EXPECT_TRUE(std::filesystem::is_directory(bench.out("a")));
}

TEST(Destination, AFileUnderAnotherFailsBeforeAnythingIsCreated) {
  Bench bench;
  bench.store({{"x", random_bytes(5'000, 30)}, {"y", random_bytes(5'000, 31)}});
  bench.chat().reset_counters();
  const std::string expected = "'x' and 'y' cannot both be restored: " + bench.out("d/a").string() +
                               " would have to be both a file and a directory; remove one of them with `tgvault rm`";
  // As a catalog written before such names were refused restores "d/a" and "d/a/b", in either order.
  const GetTarget file{&bench.entry("x"), bench.out("d/a")};
  const GetTarget under{&bench.entry("y"), bench.out("d/a/b")};
  for (const std::vector<GetTarget>& targets : {std::vector{file, under}, std::vector{under, file}}) {
    TransferProgress progress;
    EXPECT_EQ(error_of<VaultError>([&] { bench.vault().get(targets, true, progress, {}); }), expected);
  }

  EXPECT_EQ(bench.chat().calls(Call::kFetch), 0U);
  EXPECT_TRUE(std::filesystem::is_empty(bench.out_dir()));
}

TEST(Damage, DamagedPackFailsAuthenticationAndLeavesNoFile) {
  Bench bench;
  bench.store({{"a", random_bytes(20'000, 11)}});
  bench.chat().damage(bench.pack_of("a").message_id, kPackHeader.size() + 100);

  const std::string message = error_of<IntegrityError>([&] { bench.get({"a"}); });

  EXPECT_TRUE(message.starts_with("chunk ")) << message;
  EXPECT_TRUE(message.ends_with(" failed authentication (the pack is damaged or was tampered with)")) << message;
  EXPECT_FALSE(std::filesystem::exists(bench.out("a")));
  EXPECT_FALSE(has_part_file(bench.out_dir()));
}

TEST(Damage, DamagedPackLeavesAnExistingDestinationUntouched) {
  Bench bench;
  bench.store({{"a", random_bytes(20'000, 12)}});
  const Bytes local = random_bytes(10, 13);
  write_file(bench.out("a"), local);
  bench.chat().damage(bench.pack_of("a").message_id, kPackHeader.size() + 100);

  EXPECT_THROW(bench.get({"a"}, true), IntegrityError);

  EXPECT_EQ(read_file(bench.out("a")), local);
  EXPECT_FALSE(has_part_file(bench.out_dir()));
}

TEST(RangePlanning, SmallFileInALargePackIsFetchedWithARange) {
  Bench bench(engine(kLargePack));
  bench.store({{"big", random_bytes(400'000, 14)}, {"small", random_bytes(1'000, 15)}});
  const PackRef& pack = bench.pack_of("small");
  ASSERT_EQ(bench.vault().state().packs().size(), 1U);
  bench.chat().reset_counters();

  bench.get({"small"});

  const BlobLoc* loc = bench.vault().state().find(bench.entry("small").chunks.at(0));
  EXPECT_EQ(bench.chat().calls(Call::kFetch), 1U);
  EXPECT_EQ(bench.chat().fetched_bytes(), loc->stored_size);
  EXPECT_LT(bench.chat().fetched_bytes() * 100, pack.size);
}

TEST(RangePlanning, FileNeedingMostOfAPackFetchesItWholeOnce) {
  Bench bench(engine(kLargePack));
  bench.store({{"big", random_bytes(400'000, 16)}, {"small", random_bytes(60'000, 17)}});
  ASSERT_EQ(bench.vault().state().packs().size(), 1U);
  const PackRef& pack = bench.pack_of("big");
  bench.chat().reset_counters();

  bench.get({"big"});

  EXPECT_EQ(bench.chat().calls(Call::kFetch), 1U);
  EXPECT_EQ(bench.chat().fetched_bytes(), pack.size);
}

TEST(SharedChunks, ChunksSharedByRestoredFilesAreFetchedOnce) {
  Bench bench(engine(kLargePack));
  const Bytes data = random_bytes(100'000, 18);
  bench.store({{"original", data}});
  bench.store({{"copy", data}});
  ASSERT_EQ(bench.vault().state().packs().size(), 1U);
  const std::uint64_t pack_size = bench.pack_of("original").size;
  bench.chat().reset_counters();

  bench.get({"original", "copy"});

  EXPECT_EQ(bench.chat().calls(Call::kFetch), 1U);
  EXPECT_EQ(bench.chat().fetched_bytes(), pack_size);
  EXPECT_EQ(read_file(bench.out("original")), data);
  EXPECT_EQ(read_file(bench.out("copy")), data);
}

TEST(SharedChunks, RepeatedChunksInOneFileAreFetchedOnce) {
  Bench bench(engine(kLargePack));
  const Bytes block = random_bytes(50'000, 19);
  Bytes data;
  for (int i = 0; i < 8; ++i) {
    data.insert(data.end(), block.begin(), block.end());
  }
  bench.store({{"repeated", data}});
  bench.chat().reset_counters();

  bench.get({"repeated"});

  EXPECT_EQ(bench.chat().calls(Call::kFetch), 1U);
  EXPECT_LT(bench.chat().fetched_bytes(), data.size() / 2);
  EXPECT_EQ(read_file(bench.out("repeated")), data);
}

TEST(Concurrency, FetchesInFlightReachButNeverExceedDownloads) {
  EngineOptions options = engine();
  options.downloads = 3;
  Bench bench(options);
  const Bytes data = random_bytes(400'000, 20);
  bench.store({{"data", data}});
  ASSERT_GT(bench.vault().state().packs().size(), 6U);
  bench.chat().set_delay(Call::kFetch, std::chrono::milliseconds(20));
  bench.chat().reset_counters();

  bench.get({"data"});

  EXPECT_EQ(bench.chat().max_in_flight(Call::kFetch), 3U);
  EXPECT_EQ(read_file(bench.out("data")), data);
}

/// Lowers the soft limit on open descriptors while it lives.
class DescriptorLimit {
 public:
  explicit DescriptorLimit(rlim_t soft) {
    if (::getrlimit(RLIMIT_NOFILE, &saved_) != 0) {
      throw std::runtime_error("getrlimit failed");
    }
    rlimit lowered = saved_;
    lowered.rlim_cur = soft;
    if (::setrlimit(RLIMIT_NOFILE, &lowered) != 0) {
      throw std::runtime_error("setrlimit failed");
    }
  }
  DescriptorLimit(const DescriptorLimit&) = delete;
  DescriptorLimit(DescriptorLimit&&) = delete;
  DescriptorLimit& operator=(const DescriptorLimit&) = delete;
  DescriptorLimit& operator=(DescriptorLimit&&) = delete;
  ~DescriptorLimit() { ::setrlimit(RLIMIT_NOFILE, &saved_); }

 private:
  rlimit saved_{};
};

/// A soft limit of 48 descriptors leaves batches of 8 output files.
constexpr rlim_t kLowLimit = 48;

/// Files "f0", "f1", ... of `size` + i bytes each.
std::vector<std::pair<std::string, Bytes>> numbered_files(std::size_t count, std::size_t size) {
  std::vector<std::pair<std::string, Bytes>> files;
  files.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    files.emplace_back("f" + std::to_string(i), random_bytes(size + i, 100 + i));
  }
  return files;
}

std::vector<std::string> names_of(const std::vector<std::pair<std::string, Bytes>>& files) {
  std::vector<std::string> names;
  names.reserve(files.size());
  for (const auto& [name, data] : files) {
    names.push_back(name);
  }
  return names;
}

TEST(Descriptors, MoreFilesThanTheLimitAreRestoredInBatches) {
  Bench bench;
  const std::vector<std::pair<std::string, Bytes>> files = numbered_files(100, 500);
  bench.store(files);

  {
    const DescriptorLimit limit(kLowLimit);
    bench.get(names_of(files));
  }

  for (const auto& [name, data] : files) {
    EXPECT_EQ(read_file(bench.out(name)), data) << name;
    EXPECT_EQ(mode_of(bench.out(name)), kMode) << name;
  }
  EXPECT_FALSE(has_part_file(bench.out_dir()));
}

TEST(Descriptors, AFailureInALaterBatchPublishesNothing) {
  Bench bench;
  const std::vector<std::pair<std::string, Bytes>> files = numbered_files(20, 20'000);
  bench.store(files);
  // f12 lies in the second batch (f8 to f15), after the first batch was restored and sealed.
  bench.chat().damage(bench.pack_of("f12").message_id, kPackHeader.size() + 100);

  {
    const DescriptorLimit limit(kLowLimit);
    EXPECT_THROW(bench.get(names_of(files)), IntegrityError);
  }

  EXPECT_TRUE(std::filesystem::is_empty(bench.out_dir()));
}

}  // namespace
}  // namespace tgvault
