#include <algorithm>
#include <fcntl.h>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/cache.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::random_bytes;
using testing::read_file;
using testing::TempDir;
using testing::write_file;

std::vector<std::string> names_in(const std::filesystem::path& dir) {
  std::vector<std::string> names;
  for (const auto& item : std::filesystem::directory_iterator(dir)) {
    names.push_back(item.path().filename().string());
  }
  std::ranges::sort(names);
  return names;
}

mode_t permissions_of(const std::filesystem::path& path) {
  struct stat info {};
  EXPECT_EQ(::stat(path.c_str(), &info), 0) << path;
  return info.st_mode & 07777U;
}

TEST(CatalogCache, StoreThenLoadRoundTrips) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  const Bytes data = random_bytes(5000, 1);
  cache.store("AgADxyz_-9", data);
  EXPECT_EQ(cache.load("AgADxyz_-9"), data);
}

TEST(CatalogCache, EmptyEntryRoundTrips) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store("empty", {});
  EXPECT_EQ(cache.load("empty"), Bytes{});
}

TEST(CatalogCache, UnknownIdLoadsNothing) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  EXPECT_EQ(cache.load("missing"), std::nullopt);
  cache.store("present", random_bytes(10, 2));
  EXPECT_EQ(cache.load("missing"), std::nullopt);
}

TEST(CatalogCache, UnsafeIdsAreNeverLoadedOrStored) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store("good", random_bytes(10, 3));
  write_file(temp / "outside.bin", random_bytes(10, 4));
  const std::vector<std::string> unsafe = {"", "../outside", "a/b", "a.b", "a b", "\xc3\xa9", std::string(129, 'a')};
  for (const std::string& id : unsafe) {
    cache.store(id, random_bytes(10, 5));
    EXPECT_EQ(cache.load(id), std::nullopt) << id;
  }
  EXPECT_EQ(names_in(dir), std::vector<std::string>{"good.bin"});
  EXPECT_EQ(read_file(temp / "outside.bin"), random_bytes(10, 4));
}

TEST(CatalogCache, LongestSafeIdIsAccepted) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  const std::string id(128, 'Z');
  cache.store(id, random_bytes(10, 6));
  EXPECT_EQ(cache.load(id), random_bytes(10, 6));
}

TEST(CatalogCache, EntriesArePrivate) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "nested" / "vault";
  const CatalogCache cache(dir);
  cache.store("id", random_bytes(10, 7));
  EXPECT_EQ(permissions_of(dir), 0700U);
  EXPECT_EQ(permissions_of(dir / "id.bin"), 0600U);
}

TEST(CatalogCache, ExistingDirectoryIsMadePrivate) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  std::filesystem::create_directory(dir);
  ASSERT_EQ(::chmod(dir.c_str(), 0755), 0);
  CatalogCache(dir).store("id", random_bytes(10, 8));
  EXPECT_EQ(permissions_of(dir), 0700U);
}

TEST(CatalogCache, StoreReplacesAnEntryWithoutLeavingTempFiles) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store("id", random_bytes(9000, 9));
  cache.store("id", random_bytes(100, 10));
  EXPECT_EQ(cache.load("id"), random_bytes(100, 10));
  EXPECT_EQ(names_in(dir), std::vector<std::string>{"id.bin"});
}

TEST(CatalogCache, StoreReplacesByRename) {
  // A reader that opened the old entry keeps reading the old bytes: the new one is a new inode.
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store("id", random_bytes(100, 11));
  const UniqueFd old(::open((dir / "id.bin").c_str(), O_RDONLY | O_CLOEXEC));  // NOLINT(*-vararg): POSIX open
  ASSERT_TRUE(old.valid());
  cache.store("id", random_bytes(100, 12));
  Bytes seen(100);
  ASSERT_TRUE(read_exact_at(old.get(), seen, 0, "old entry"));
  EXPECT_EQ(seen, random_bytes(100, 11));
  EXPECT_EQ(cache.load("id"), random_bytes(100, 12));
}

TEST(CatalogCache, DamagedEntryIsReturnedAsIs) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store("id", random_bytes(100, 13));
  const Bytes damaged = random_bytes(37, 14);
  write_file(dir / "id.bin", damaged);
  EXPECT_EQ(cache.load("id"), damaged);
}

TEST(CatalogCache, DirectoryEntryLoadsNothing) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  std::filesystem::create_directories(dir / "id.bin");
  EXPECT_EQ(CatalogCache(dir).load("id"), std::nullopt);
}

TEST(CatalogCache, EmptyDirectoryPathDisablesTheCache) {
  const CatalogCache cache{std::filesystem::path()};
  cache.store("id", random_bytes(10, 15));
  EXPECT_EQ(cache.load("id"), std::nullopt);
}

TEST(CatalogCache, RetainKeepsOnlyTheNamedEntriesAndTheLock) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  for (const std::string id : {"a", "b", "c", "d"}) {
    cache.store(id, random_bytes(10, 16));
  }
  const UniqueFd lock = cache.lock_writer();
  write_file(dir / "a.bin.Xy12Ab", random_bytes(10, 17));
  write_file(dir / "stray.txt", random_bytes(10, 18));
  cache.retain({"b", "d", "never-stored"});
  EXPECT_EQ(names_in(dir), (std::vector<std::string>{"b.bin", "d.bin", "lock"}));
  EXPECT_EQ(cache.load("b"), random_bytes(10, 16));
}

TEST(CatalogCache, RetainNothingEmptiesTheCache) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store("a", random_bytes(10, 19));
  cache.retain({});
  EXPECT_TRUE(names_in(dir).empty());
}

TEST(CatalogCache, RetainOnAMissingDirectoryDoesNothing) {
  const TempDir temp;
  const CatalogCache cache(temp / "missing");
  cache.retain({"a"});
  EXPECT_FALSE(std::filesystem::exists(temp / "missing"));
}

TEST(CatalogCache, LockWriterCreatesAPrivateLockFile) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const UniqueFd lock = CatalogCache(dir).lock_writer();
  EXPECT_TRUE(lock.valid());
  EXPECT_EQ(permissions_of(dir), 0700U);
  EXPECT_EQ(permissions_of(dir / "lock"), 0600U);
}

TEST(CatalogCache, LockWriterIsExclusive) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  const UniqueFd first = cache.lock_writer();
  EXPECT_EQ(error_of<VaultError>([&] { (void)cache.lock_writer(); }),
            "another tgvault process is changing this vault right now (lock: " + (dir / "lock").string() + ")");
}

TEST(CatalogCache, LockWriterSucceedsAfterTheHolderCloses) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  UniqueFd first = cache.lock_writer();
  first.reset();
  const UniqueFd second = cache.lock_writer();
  EXPECT_TRUE(second.valid());
}

TEST(CatalogCache, LockWriterFailsWhenTheDirectoryCannotBeCreated) {
  const TempDir temp;
  write_file(temp / "file", random_bytes(1, 20));
  const std::filesystem::path dir = temp / "file" / "vault";
  EXPECT_EQ(error_of<VaultError>([&] { (void)CatalogCache(dir).lock_writer(); }),
            "cannot create the cache directory " + dir.string() + " (set TGVAULT_CACHE_DIR)");
}

TEST(CatalogCache, StoreIntoAnUncreatableDirectoryIsHarmless) {
  const TempDir temp;
  write_file(temp / "file", random_bytes(1, 21));
  const CatalogCache cache(temp / "file" / "vault");
  EXPECT_NO_THROW(cache.store("id", random_bytes(10, 22)));
  EXPECT_EQ(cache.load("id"), std::nullopt);
}

// Root marks.

constexpr std::string_view kVaultId = "00112233445566778899aabbccddeeff";

std::filesystem::path mark_path(const std::filesystem::path& dir) {
  return dir / (std::string(kVaultId) + ".mark");
}

TEST(RootMarks, StoreThenLoadRoundTrips) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store_mark(kVaultId, {.generation = 5, .file_unique_id = "AgADroot_-1"});
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{5, "AgADroot_-1"}));
}

TEST(RootMarks, AVaultWithoutAMarkLoadsNothing) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  EXPECT_EQ(cache.load_mark(kVaultId), std::nullopt);
}

TEST(RootMarks, NeverMoveBackToALowerGeneration) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store_mark(kVaultId, {5, "five"});
  cache.store_mark(kVaultId, {4, "four"});
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{5, "five"}));
}

TEST(RootMarks, AnotherRootOfTheSameOrAHigherGenerationReplacesTheMark) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store_mark(kVaultId, {5, "five"});
  cache.store_mark(kVaultId, {5, "other"});
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{5, "other"}));
  cache.store_mark(kVaultId, {6, "six"});
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{6, "six"}));
}

TEST(RootMarks, AreKeptPerVault) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store_mark("aa", {1, "first"});
  cache.store_mark("bb", {7, "second"});
  EXPECT_EQ(cache.load_mark("aa"), (RootMark{1, "first"}));
  EXPECT_EQ(cache.load_mark("bb"), (RootMark{7, "second"}));
}

TEST(RootMarks, MalformedMarksLoadNothingAndAreReplaced) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  for (const std::string_view text : {"", "5", "5 u", "5 \n", " 5 u\n", "x u\n", "-1 u\n", "5x u\n", "5 u/v\n",
                                      "5 u\nmore\n", "18446744073709551616 u\n"}) {
    SCOPED_TRACE(text);
    write_file(mark_path(cache.dir()), as_bytes(text));
    EXPECT_EQ(cache.load_mark(kVaultId), std::nullopt);
  }
  cache.store_mark(kVaultId, {1, "fresh"});
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{1, "fresh"}));
}

TEST(RootMarks, UnsafeIdsStoreNothing) {
  const TempDir temp;
  const CatalogCache cache(temp / "vault");
  cache.store_mark("../escape", {1, "root"});
  cache.store_mark(kVaultId, {1, "not/safe"});
  EXPECT_EQ(cache.load_mark("../escape"), std::nullopt);
  EXPECT_EQ(cache.load_mark(kVaultId), std::nullopt);
  EXPECT_FALSE(std::filesystem::exists(temp / "escape.mark"));
}

TEST(RootMarks, ArePrivateAndSurviveRetain) {
  const TempDir temp;
  const std::filesystem::path dir = temp / "vault";
  const CatalogCache cache(dir);
  cache.store_mark(kVaultId, {3, "root"});
  cache.store("a", random_bytes(10, 23));
  cache.retain({});
  EXPECT_EQ(names_in(dir), (std::vector<std::string>{mark_path(dir).filename().string()}));
  EXPECT_EQ(permissions_of(mark_path(dir)), 0600U);
  EXPECT_EQ(cache.load_mark(kVaultId), (RootMark{3, "root"}));
}

TEST(RootMarks, AnEmptyDirectoryPathDisablesThem) {
  const CatalogCache cache{std::filesystem::path()};
  cache.store_mark(kVaultId, {1, "root"});
  EXPECT_EQ(cache.load_mark(kVaultId), std::nullopt);
}

}  // namespace
}  // namespace tgvault
