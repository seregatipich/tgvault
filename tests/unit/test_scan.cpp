#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/scan.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::random_bytes;
using testing::set_mtime;
using testing::TempDir;
using testing::write_file;

ScanResult scan(const std::vector<std::filesystem::path>& paths,
                const std::optional<std::string>& name = std::nullopt) {
  return scan_paths(paths, name);
}

std::vector<std::string> names_of(const ScanResult& result) {
  std::vector<std::string> names;
  names.reserve(result.files.size());
  for (const PutFile& file : result.files) {
    names.push_back(file.name);
  }
  return names;
}

void make_fifo(const std::filesystem::path& path) {
  ASSERT_EQ(::mkfifo(path.c_str(), 0600), 0) << path;
}

TEST(ScanPaths, StoresOneFileUnderItsBaseName) {
  const TempDir dir;
  write_file(dir / "sub/report.txt", random_bytes(10, 1));
  const ScanResult result = scan({dir / "sub/report.txt"});
  ASSERT_EQ(result.files.size(), 1U);
  EXPECT_EQ(result.files[0].name, "report.txt");
  EXPECT_EQ(result.files[0].path, dir / "sub/report.txt");
  EXPECT_EQ(result.skipped, 0U);
}

TEST(ScanPaths, NameOverridesTheBaseNameOfAFile) {
  const TempDir dir;
  write_file(dir / "report.txt", random_bytes(10, 1));
  const ScanResult result = scan({dir / "report.txt"}, "docs/2024.txt");
  EXPECT_EQ(names_of(result), std::vector<std::string>{"docs/2024.txt"});
}

TEST(ScanPaths, NameNeedsExactlyOnePath) {
  const TempDir dir;
  write_file(dir / "a", random_bytes(1, 1));
  write_file(dir / "b", random_bytes(1, 2));
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "a", dir / "b"}, "x"); }), "--name needs exactly one PATH");
  EXPECT_EQ(error_of<VaultError>([&] { scan({}, "x"); }), "--name needs exactly one PATH");
}

TEST(ScanPaths, NoPathsGiveNoFiles) {
  const ScanResult result = scan({});
  EXPECT_TRUE(result.files.empty());
  EXPECT_EQ(result.skipped, 0U);
}

TEST(ScanPaths, ReportsSizeNanosecondMtimeAndPermissionBits) {
  const TempDir dir;
  const std::filesystem::path file = dir / "data.bin";
  write_file(file, random_bytes(1234, 3));
  constexpr std::int64_t kMtime = 1'700'000'000'123'456'789;
  set_mtime(file, kMtime);
  ASSERT_EQ(::chmod(file.c_str(), 04751), 0);
  const ScanResult result = scan({file});
  ASSERT_EQ(result.files.size(), 1U);
  EXPECT_EQ(result.files[0].size, 1234U);
  EXPECT_EQ(result.files[0].mtime_ns, kMtime);
  EXPECT_EQ(result.files[0].mode, 04751U);
}

TEST(ScanPaths, WalksADirectoryRecursivelyUnderItsName) {
  const TempDir dir;
  write_file(dir / "photos/b.jpg", random_bytes(5, 1));
  write_file(dir / "photos/2024/june/a.jpg", random_bytes(7, 2));
  write_file(dir / "photos/2024/c.jpg", random_bytes(9, 3));
  std::filesystem::create_directories(dir / "photos/empty/deeper");
  const ScanResult result = scan({dir / "photos"});
  EXPECT_EQ(names_of(result),
            (std::vector<std::string>{"photos/2024/c.jpg", "photos/2024/june/a.jpg", "photos/b.jpg"}));
  EXPECT_EQ(result.files[0].path, dir / "photos/2024/c.jpg");
  EXPECT_EQ(result.files[0].size, 9U);
  EXPECT_EQ(result.skipped, 0U);
}

TEST(ScanPaths, NamePrefixesTheFilesOfADirectory) {
  const TempDir dir;
  write_file(dir / "photos/2024/a.jpg", random_bytes(5, 1));
  write_file(dir / "photos/b.jpg", random_bytes(5, 2));
  const ScanResult result = scan({dir / "photos"}, "backup/pics");
  EXPECT_EQ(names_of(result), (std::vector<std::string>{"backup/pics/2024/a.jpg", "backup/pics/b.jpg"}));
}

TEST(ScanPaths, NamesADotPathAfterTheDirectoryItResolvesTo) {
  const TempDir dir;
  write_file(dir / "photos/a.jpg", random_bytes(5, 1));
  std::filesystem::create_directories(dir / "photos/sub");
  EXPECT_EQ(names_of(scan({dir / "photos/."})), std::vector<std::string>{"photos/a.jpg"});
  EXPECT_EQ(names_of(scan({dir / "photos/sub/.."})), std::vector<std::string>{"photos/a.jpg"});
}

TEST(ScanPaths, EmptyDirectoryGivesNoFiles) {
  const TempDir dir;
  std::filesystem::create_directories(dir / "empty");
  const ScanResult result = scan({dir / "empty"});
  EXPECT_TRUE(result.files.empty());
  EXPECT_EQ(result.skipped, 0U);
}

TEST(ScanPaths, SortsFilesOfSeveralPathsByName) {
  const TempDir dir;
  write_file(dir / "zeta.txt", random_bytes(1, 1));
  write_file(dir / "music/b.mp3", random_bytes(1, 2));
  write_file(dir / "alpha.txt", random_bytes(1, 3));
  write_file(dir / "music/a.mp3", random_bytes(1, 4));
  const ScanResult result = scan({dir / "zeta.txt", dir / "music", dir / "alpha.txt"});
  EXPECT_EQ(names_of(result), (std::vector<std::string>{"alpha.txt", "music/a.mp3", "music/b.mp3", "zeta.txt"}));
}

TEST(ScanPaths, SkipsAndCountsSymlinksAndSpecialFilesInsideADirectory) {
  const TempDir dir;
  write_file(dir / "tree/real.txt", random_bytes(3, 1));
  write_file(dir / "outside/target.txt", random_bytes(3, 2));
  std::filesystem::create_symlink(dir / "outside/target.txt", dir / "tree/link.txt");
  std::filesystem::create_directory_symlink(dir / "outside", dir / "tree/linked-dir");
  std::filesystem::create_symlink(dir / "missing", dir / "tree/dangling");
  make_fifo(dir / "tree/pipe");
  const ScanResult result = scan({dir / "tree"});
  EXPECT_EQ(names_of(result), std::vector<std::string>{"tree/real.txt"});
  EXPECT_EQ(result.skipped, 4U);
}

TEST(ScanPaths, FollowsASymlinkToAFileGivenAsPath) {
  const TempDir dir;
  write_file(dir / "target.bin", random_bytes(321, 1));
  constexpr std::int64_t kMtime = 1'600'000'000'000'000'001;
  set_mtime(dir / "target.bin", kMtime);
  std::filesystem::create_symlink(dir / "target.bin", dir / "alias.bin");
  const ScanResult result = scan({dir / "alias.bin"});
  ASSERT_EQ(result.files.size(), 1U);
  EXPECT_EQ(result.files[0].name, "alias.bin");
  EXPECT_EQ(result.files[0].path, dir / "alias.bin");
  EXPECT_EQ(result.files[0].size, 321U);
  EXPECT_EQ(result.files[0].mtime_ns, kMtime);
  EXPECT_EQ(result.skipped, 0U);
}

TEST(ScanPaths, FollowsASymlinkToADirectoryGivenAsPath) {
  const TempDir dir;
  write_file(dir / "real/a.txt", random_bytes(4, 1));
  std::filesystem::create_directory_symlink(dir / "real", dir / "alias");
  const ScanResult result = scan({dir / "alias"});
  ASSERT_EQ(names_of(result), std::vector<std::string>{"alias/a.txt"});
  EXPECT_EQ(result.files[0].path, dir / "alias/a.txt");
}

TEST(ScanPaths, RejectsAMissingPath) {
  const TempDir dir;
  const std::filesystem::path missing = dir / "missing.txt";
  EXPECT_EQ(error_of<VaultError>([&] { scan({missing}); }),
            "cannot read " + missing.string() + ": No such file or directory");
}

TEST(ScanPaths, RejectsADanglingSymlinkGivenAsPath) {
  const TempDir dir;
  std::filesystem::create_symlink(dir / "missing", dir / "dangling");
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "dangling"}); }),
            "cannot read " + (dir / "dangling").string() + ": No such file or directory");
}

TEST(ScanPaths, RejectsAPathThatIsNeitherFileNorDirectory) {
  const TempDir dir;
  make_fifo(dir / "pipe");
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "pipe"}); }),
            (dir / "pipe").string() + " is neither a file nor a directory");
}

TEST(ScanPaths, RejectsAnUnreadableSubdirectory) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root reads any directory";
  }
  const TempDir dir;
  write_file(dir / "tree/locked/a.txt", random_bytes(1, 1));
  ASSERT_EQ(::chmod((dir / "tree/locked").c_str(), 0), 0);
  const std::string message = error_of<VaultError>([&] { scan({dir / "tree"}); });
  ASSERT_EQ(::chmod((dir / "tree/locked").c_str(), 0700), 0);
  EXPECT_EQ(message, "cannot read " + (dir / "tree").string() + ": Permission denied");
}

TEST(ScanPaths, RejectsTwoFilesWithTheSameName) {
  const TempDir dir;
  write_file(dir / "one/notes.txt", random_bytes(1, 1));
  write_file(dir / "two/notes.txt", random_bytes(1, 2));
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "one/notes.txt", dir / "two/notes.txt"}); }),
            "two files would be stored as 'notes.txt'");
}

TEST(ScanPaths, RejectsAFileCollidingWithAFileOfADirectory) {
  const TempDir dir;
  write_file(dir / "a/docs/x.txt", random_bytes(1, 1));
  write_file(dir / "b/docs/x.txt", random_bytes(1, 2));
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "a/docs", dir / "b/docs"}); }),
            "two files would be stored as 'docs/x.txt'");
}

TEST(ScanPaths, RejectsAFileNameWithAControlCharacter) {
  const TempDir dir;
  write_file(dir / "bad\nname.txt", random_bytes(1, 1));
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "bad\nname.txt"}); }),
            "'bad\nname.txt' contains a control character");
}

TEST(ScanPaths, RejectsAControlCharacterInsideADirectory) {
  const TempDir dir;
  write_file(dir / "tree/ok.txt", random_bytes(1, 1));
  write_file(dir / "tree/tab\there.txt", random_bytes(1, 2));
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "tree"}); }), "'tree/tab\there.txt' contains a control character");
}

TEST(ScanPaths, RejectsInvalidNames) {
  const TempDir dir;
  write_file(dir / "file.txt", random_bytes(1, 1));
  write_file(dir / "tree/a.txt", random_bytes(1, 2));
  const std::string invalid = "' is not a valid name: use a relative path without empty, '.' or '..' parts";
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "file.txt"}, ""); }), "a name in the vault must not be empty");
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "file.txt"}, "../x"); }), "'../x" + invalid);
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "file.txt"}, "/abs"); }), "'/abs" + invalid);
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "tree"}, "dir/"); }), "'dir//a.txt" + invalid);
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "tree"}, "."); }), "'./a.txt" + invalid);
}

TEST(ScanPaths, RejectsANameLongerThan4096Bytes) {
  const TempDir dir;
  write_file(dir / "file.txt", random_bytes(1, 1));
  const std::string name(4097, 'n');
  EXPECT_EQ(error_of<VaultError>([&] { scan({dir / "file.txt"}, name); }),
            "'" + name.substr(0, 200) + "...' is longer than 4096 bytes");
}

}  // namespace
}  // namespace tgvault
