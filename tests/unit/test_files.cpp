#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>
#include <tgvault/files.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::random_bytes;
using testing::read_file;
using testing::TempDir;
using testing::write_file;

constexpr std::int64_t kMtimeNs = 1'700'000'000'123'456'789;

/// The restore part files of `name` in `dir`.
std::vector<std::filesystem::path> parts_of(const std::filesystem::path& dir, const std::string& name) {
  std::vector<std::filesystem::path> parts;
  for (const auto& item : std::filesystem::directory_iterator(dir)) {
    const std::string file = item.path().filename().string();
    if (file.starts_with("." + name + ".") && file.ends_with(kPartSuffix)) {
      parts.push_back(item.path());
    }
  }
  return parts;
}

struct stat stat_of(const std::filesystem::path& path) {
  struct stat info {};
  EXPECT_EQ(::stat(path.c_str(), &info), 0) << path;
  return info;
}

std::string already_exists(const std::filesystem::path& path) {
  return path.string() + " already exists; pass --overwrite to replace it";
}

UniqueFd open_file(const std::filesystem::path& path, int flags) {
  return UniqueFd(::open(path.c_str(), flags | O_CLOEXEC, 0600));  // NOLINT(*-vararg): POSIX open
}

TEST(OutputFile, WritesAtOffsetsOutOfOrder) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out.bin";
  const Bytes data = random_bytes(10'000, 1);
  const ByteView view(data);
  {
    OutputFile file(path, data.size(), false);
    file.write_at(view.subspan(6000), 6000);
    file.write_at(view.subspan(0, 3000), 0);
    file.write_at(view.subspan(3000, 3000), 3000);
    file.finish(false, kMtimeNs, 0644);
  }
  EXPECT_EQ(read_file(path), data);
  EXPECT_TRUE(parts_of(temp.path(), "out.bin").empty());
}

TEST(OutputFile, ConcurrentWritesOfDisjointRanges) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out.bin";
  constexpr std::size_t kPiece = 4096;
  constexpr std::size_t kPieces = 8;
  const Bytes data = random_bytes(kPiece * kPieces, 2);
  OutputFile file(path, data.size(), false);
  {
    std::vector<std::jthread> writers;
    for (std::size_t i = 0; i < kPieces; ++i) {
      writers.emplace_back([&, i] { file.write_at(ByteView(data).subspan(i * kPiece, kPiece), i * kPiece); });
    }
  }
  file.finish(false, kMtimeNs, 0600);
  EXPECT_EQ(read_file(path), data);
}

TEST(OutputFile, UnwrittenRangesAreZeroAndSizeIsKept) {
  const TempDir temp;
  const std::filesystem::path path = temp / "sparse.bin";
  OutputFile file(path, 100, false);
  file.write_at(random_bytes(10, 3), 50);
  file.finish(false, kMtimeNs, 0644);
  Bytes expected(100);
  const Bytes middle = random_bytes(10, 3);
  std::ranges::copy(middle, expected.begin() + 50);
  EXPECT_EQ(read_file(path), expected);
}

TEST(OutputFile, EmptyFile) {
  const TempDir temp;
  const std::filesystem::path path = temp / "empty";
  OutputFile file(path, 0, false);
  file.finish(false, kMtimeNs, 0644);
  EXPECT_EQ(read_file(path), Bytes{});
}

TEST(OutputFile, FinishSetsModeAndNanosecondMtime) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  OutputFile file(path, 1, false);
  file.write_at(random_bytes(1, 4), 0);
  file.finish(false, kMtimeNs, 0754);
  const struct stat info = stat_of(path);
  EXPECT_EQ(info.st_mode & 07777U, 0754U);
  EXPECT_EQ(info.st_mtim.tv_sec, 1'700'000'000);
  EXPECT_EQ(info.st_mtim.tv_nsec, 123'456'789);
}

TEST(OutputFile, FinishDropsSpecialModeBits) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  OutputFile file(path, 0, false);
  file.finish(false, kMtimeNs, 0104755);
  EXPECT_EQ(stat_of(path).st_mode & 07777U, 0755U);
}

TEST(OutputFile, FinishHandlesMtimeBeforeTheEpoch) {
  const TempDir temp;
  const std::filesystem::path path = temp / "old";
  OutputFile file(path, 0, false);
  file.finish(false, -1'500'000'000, 0644);
  const struct stat info = stat_of(path);
  EXPECT_EQ(info.st_mtim.tv_sec, -2);
  EXPECT_EQ(info.st_mtim.tv_nsec, 500'000'000);
}

TEST(OutputFile, DestinationIsUntouchedUntilFinish) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  OutputFile file(path, 4, false);
  file.write_at(random_bytes(4, 5), 0);
  EXPECT_FALSE(std::filesystem::exists(path));
  file.finish(false, kMtimeNs, 0644);
  EXPECT_TRUE(std::filesystem::exists(path));
}

TEST(OutputFile, PartFileIsPrivateWhileWriting) {
  const TempDir temp;
  const OutputFile file(temp / "out", 16, false);
  const std::vector<std::filesystem::path> parts = parts_of(temp.path(), "out");
  ASSERT_EQ(parts.size(), 1U);
  EXPECT_EQ(stat_of(parts[0]).st_mode & 07777U, 0600U);
  EXPECT_EQ(stat_of(parts[0]).st_size, 16);
}

TEST(OutputFile, CreatesMissingParentDirectories) {
  const TempDir temp;
  const std::filesystem::path path = temp / "a" / "b" / "out";
  OutputFile file(path, 3, false);
  file.write_at(random_bytes(3, 6), 0);
  file.finish(false, kMtimeNs, 0644);
  EXPECT_EQ(read_file(path), random_bytes(3, 6));
}

TEST(OutputFile, DestroyingAnUnfinishedFileRemovesThePart) {
  const TempDir temp;
  {
    const OutputFile file(temp / "out", 16, false);
    file.write_at(random_bytes(16, 7), 0);
    ASSERT_EQ(parts_of(temp.path(), "out").size(), 1U);
  }
  EXPECT_TRUE(std::filesystem::is_empty(temp.path()));
}

TEST(OutputFile, ExistingDestinationIsNotReplacedWithoutOverwrite) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  write_file(path, random_bytes(8, 8));
  EXPECT_EQ(error_of<VaultError>([&] { const OutputFile file(path, 8, false); }), already_exists(path));
  EXPECT_EQ(read_file(path), random_bytes(8, 8));
  EXPECT_TRUE(parts_of(temp.path(), "out").empty());
}

TEST(OutputFile, DestinationThatAppearsBeforeFinishIsNotReplaced) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  {
    OutputFile file(path, 8, false);
    file.write_at(random_bytes(8, 9), 0);
    write_file(path, random_bytes(8, 10));
    EXPECT_EQ(error_of<VaultError>([&] { file.finish(false, kMtimeNs, 0644); }), already_exists(path));
  }
  EXPECT_EQ(read_file(path), random_bytes(8, 10));
  EXPECT_TRUE(parts_of(temp.path(), "out").empty());
}

TEST(OutputFile, OverwriteReplacesTheDestination) {
  const TempDir temp;
  const std::filesystem::path path = temp / "out";
  write_file(path, random_bytes(100, 11));
  OutputFile file(path, 8, true);
  file.write_at(random_bytes(8, 12), 0);
  file.finish(true, kMtimeNs, 0644);
  EXPECT_EQ(read_file(path), random_bytes(8, 12));
  EXPECT_TRUE(parts_of(temp.path(), "out").empty());
}

TEST(OutputFile, DirectoryDestinationIsRefusedEvenWithOverwrite) {
  const TempDir temp;
  const std::filesystem::path path = temp / "dir";
  std::filesystem::create_directory(path);
  EXPECT_EQ(error_of<VaultError>([&] { const OutputFile file(path, 0, true); }), path.string() + " is a directory");
}

TEST(CheckDestination, MissingPathPasses) {
  const TempDir temp;
  EXPECT_NO_THROW(check_destination(temp / "missing", false));
  EXPECT_NO_THROW(check_destination(temp / "missing", true));
}

TEST(CheckDestination, ExistingFileNeedsOverwrite) {
  const TempDir temp;
  const std::filesystem::path path = temp / "file";
  write_file(path, random_bytes(1, 13));
  EXPECT_EQ(error_of<VaultError>([&] { check_destination(path, false); }), already_exists(path));
  EXPECT_NO_THROW(check_destination(path, true));
}

TEST(CheckDestination, DanglingSymlinkCountsAsExisting) {
  const TempDir temp;
  const std::filesystem::path path = temp / "link";
  std::filesystem::create_symlink(temp / "nowhere", path);
  EXPECT_EQ(error_of<VaultError>([&] { check_destination(path, false); }), already_exists(path));
  EXPECT_NO_THROW(check_destination(path, true));
}

TEST(CheckDestination, DirectoryIsAlwaysAnError) {
  const TempDir temp;
  const std::filesystem::path path = temp / "dir";
  std::filesystem::create_directory(path);
  EXPECT_EQ(error_of<VaultError>([&] { check_destination(path, false); }), path.string() + " is a directory");
  EXPECT_EQ(error_of<VaultError>([&] { check_destination(path, true); }), path.string() + " is a directory");
}

TEST(FdIo, WriteAllThenReadExactRoundTrips) {
  const TempDir temp;
  const UniqueFd fd = open_file(temp / "f", O_RDWR | O_CREAT);
  ASSERT_TRUE(fd.valid());
  const Bytes data = random_bytes(70'000, 14);
  write_all_at(fd.get(), data, 5, "f");
  Bytes out(data.size());
  EXPECT_TRUE(read_exact_at(fd.get(), out, 5, "f"));
  EXPECT_EQ(out, data);
}

TEST(FdIo, ReadExactReturnsFalseAtEndOfFile) {
  const TempDir temp;
  write_file(temp / "f", random_bytes(10, 15));
  const UniqueFd fd = open_file(temp / "f", O_RDONLY);
  ASSERT_TRUE(fd.valid());
  Bytes out(11);
  EXPECT_FALSE(read_exact_at(fd.get(), out, 0, "f"));
  Bytes past(1);
  EXPECT_FALSE(read_exact_at(fd.get(), past, 10, "f"));
  Bytes exact(10);
  EXPECT_TRUE(read_exact_at(fd.get(), exact, 0, "f"));
}

TEST(FdIo, EmptyBuffersNeedNoIo) {
  Bytes empty;
  EXPECT_TRUE(read_exact_at(-1, empty, 0, "nothing"));
  EXPECT_NO_THROW(write_all_at(-1, {}, 0, "nothing"));
}

TEST(FdIo, ReadErrorNamesTheFile) {
  const TempDir temp;
  const UniqueFd fd = open_file(temp / "f", O_WRONLY | O_CREAT);
  ASSERT_TRUE(fd.valid());
  Bytes out(1);
  EXPECT_EQ(error_of<VaultError>([&] { (void)read_exact_at(fd.get(), out, 0, "the file"); }),
            "cannot read the file: Bad file descriptor");
}

TEST(FdIo, WriteErrorNamesTheFile) {
  const TempDir temp;
  write_file(temp / "f", random_bytes(1, 16));
  const UniqueFd fd = open_file(temp / "f", O_RDONLY);
  ASSERT_TRUE(fd.valid());
  EXPECT_EQ(error_of<VaultError>([&] { write_all_at(fd.get(), random_bytes(1, 17), 0, "the file"); }),
            "cannot write the file: Bad file descriptor");
}

TEST(UniqueFd, MoveTransfersOwnership) {
  const TempDir temp;
  UniqueFd first = open_file(temp / "f", O_RDWR | O_CREAT);
  ASSERT_TRUE(first.valid());
  const int raw = first.get();
  UniqueFd second(std::move(first));
  EXPECT_EQ(second.get(), raw);
  second.reset();
  EXPECT_FALSE(second.valid());
  EXPECT_EQ(::fcntl(raw, F_GETFD), -1);
}

}  // namespace
}  // namespace tgvault
