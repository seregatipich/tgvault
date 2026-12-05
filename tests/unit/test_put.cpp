// Vault::put: the upload pipeline over the in-memory chat. Reports, packing, deduplication,
// compression, unchanged and conflicting files, source failures, upload failures with
// checkpoints and cleanup, cancellation and upload concurrency.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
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
using testing::Fault;
using testing::random_bytes;
using testing::set_mtime;
using testing::TempDir;
using testing::wait_until;
using testing::write_file;

constexpr std::string_view kPassphrase = "correct horse battery staple";
constexpr ChunkParams kChunks{.min_size = 1024, .avg_size = 4096, .max_size = 16384};
constexpr std::uint64_t kSmallPack = std::uint64_t{32} << 10U;
constexpr std::int64_t kMtime = 1'700'000'000'123'456'789;
constexpr std::uint32_t kPermissionBits = 07777;

EngineOptions engine(std::uint64_t pack_size = kSmallPack) {
  return {.pack_size = pack_size, .uploads = 2, .downloads = 2, .threads = 2, .zstd_level = 3, .checkpoint_packs = 32};
}

/// Text-like data that zstd shrinks a lot; no two lines are equal, so no chunk repeats.
Bytes compressible_bytes(std::size_t size) {
  std::string text;
  for (std::size_t line = 0; text.size() < size; ++line) {
    text += "line " + std::to_string(line) + " of a very repetitive log file\n";
  }
  text.resize(size);
  const ByteView bytes = as_bytes(text);
  return {bytes.begin(), bytes.end()};
}

/// The pack documents in the chat: every document that is not the root or a segment.
std::vector<FakeMessage> packs_in(const FakeTransport& chat) {
  std::vector<FakeMessage> out = chat.messages();
  std::erase_if(out, [](const FakeMessage& message) {
    return message.file_id.empty() || message.file_name.starts_with("tgvault-");
  });
  return out;
}

std::uint64_t pack_bytes(const State& state) {
  std::uint64_t total = 0;
  for (const PackRef& pack : state.packs()) {
    total += pack.size;
  }
  return total;
}

/// A vault in a fake chat plus a directory for source files.
class Bench {
 public:
  explicit Bench(const EngineOptions& options = engine())
      : vault_(Vault::create(chat_, kPassphrase, {.scrypt_log_n = 10, .chunk_params = kChunks}, options, nullptr, {})) {
    chat_.reset_counters();
  }

  [[nodiscard]] FakeTransport& chat() noexcept { return chat_; }
  [[nodiscard]] Vault& vault() const noexcept { return *vault_; }
  [[nodiscard]] std::filesystem::path path(std::string_view name) const { return dir_ / "src" / name; }

  /// Writes source file `name` and describes it as a scan would.
  PutFile file(const std::string& name, ByteView data, std::int64_t mtime_ns = kMtime) const {
    const std::filesystem::path where = path(name);
    write_file(where, data);
    set_mtime(where, mtime_ns);
    return describe(where, name);
  }

  static PutFile describe(const std::filesystem::path& where, const std::string& name) {
    struct stat info {};
    if (::stat(where.c_str(), &info) != 0) {
      throw std::runtime_error("cannot stat " + where.string());
    }
    return {where, name, static_cast<std::uint64_t>(info.st_size),
            static_cast<std::int64_t>(info.st_mtim.tv_sec) * 1'000'000'000 + info.st_mtim.tv_nsec,
            static_cast<std::uint32_t>(info.st_mode) & kPermissionBits};
  }

  PutReport put(std::vector<PutFile> files, bool replace = false, std::stop_token stop = {}) {
    TransferProgress progress;
    return vault_->put(std::move(files), replace, progress, std::move(stop));
  }

  /// Reopens the vault from the chat, as a later run would.
  [[nodiscard]] std::unique_ptr<Vault> reopen() { return Vault::open(chat_, kPassphrase, engine(), nullptr, {}); }

 private:
  FakeTransport chat_;
  TempDir dir_;
  std::unique_ptr<Vault> vault_;
};

TEST(PutReport, CountsAddedFilesBytesPacksAndProgress) {
  Bench bench;
  const Bytes big = random_bytes(100'000, 1);
  const Bytes small = random_bytes(3'000, 2);
  TransferProgress progress;
  const PutReport report = bench.vault().put(
      {bench.file("big", big), bench.file("small", small), bench.file("empty", {})}, false, progress, {});

  const std::vector<FakeMessage> packs = packs_in(bench.chat());
  std::uint64_t sent = 0;
  for (const FakeMessage& pack : packs) {
    sent += pack.data.size();
  }
  EXPECT_EQ(report.added, 3U);
  EXPECT_EQ(report.replaced, 0U);
  EXPECT_EQ(report.unchanged, 0U);
  EXPECT_TRUE(report.failures.empty());
  EXPECT_EQ(report.total_bytes, big.size() + small.size());
  EXPECT_EQ(report.packs, packs.size());
  EXPECT_EQ(report.packs, bench.vault().state().packs().size());
  EXPECT_GT(report.packs, 1U);
  EXPECT_EQ(report.uploaded_bytes, sent);
  EXPECT_EQ(progress.total.load(), big.size() + small.size());
  EXPECT_EQ(progress.done.load(), big.size() + small.size());
  EXPECT_EQ(progress.network.load(), sent);
  EXPECT_EQ(bench.vault().state().files().size(), 3U);
}

TEST(PutReport, CountsReplacedAndUnchangedFiles) {
  Bench bench;
  bench.put({bench.file("kept", random_bytes(2'000, 1)), bench.file("changed", random_bytes(2'000, 2))});

  const PutReport report =
      bench.put({bench.file("kept", random_bytes(2'000, 1)), bench.file("changed", random_bytes(5'000, 3), kMtime + 1),
                 bench.file("new", random_bytes(1'000, 4))},
                true);

  EXPECT_EQ(report.added, 1U);
  EXPECT_EQ(report.replaced, 1U);
  EXPECT_EQ(report.unchanged, 1U);
  EXPECT_EQ(report.total_bytes, 8'000U);
  EXPECT_EQ(report.packs, 1U);
}

TEST(Packing, PacksFitThePackSizeAndStartWithTheHeader) {
  Bench bench;
  const Bytes data = random_bytes(300'000, 5);
  const PutReport report = bench.put({bench.file("data", data)});

  const std::vector<FakeMessage> packs = packs_in(bench.chat());
  ASSERT_EQ(packs.size(), report.packs);
  std::uint64_t stored = 0;
  for (const FakeMessage& pack : packs) {
    EXPECT_LE(pack.data.size(), kSmallPack);
    ASSERT_GE(pack.data.size(), kPackHeader.size());
    EXPECT_TRUE(std::equal(kPackHeader.begin(), kPackHeader.end(), pack.data.begin()));
    stored += pack.data.size();
  }
  // Every pack but the last is closed only when the next blob does not fit, so it is fuller
  // than the pack size minus the largest sealed blob.
  const std::uint64_t largest_blob = kChunks.max_size + kSealOverhead;
  EXPECT_GE(packs.size(), (stored + kSmallPack - 1) / kSmallPack);
  EXPECT_LE(packs.size(), stored / (kSmallPack - largest_blob) + 1);
}

TEST(Dedup, SameContentUnderAnotherNameUploadsNoPack) {
  Bench bench;
  const Bytes data = random_bytes(80'000, 6);
  bench.put({bench.file("first", data)});
  bench.chat().reset_counters();

  const PutReport report = bench.put({bench.file("second", data)});

  EXPECT_EQ(report.added, 1U);
  EXPECT_EQ(report.packs, 0U);
  EXPECT_EQ(report.uploaded_bytes, 0U);
  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.vault().state().file("second")->chunks, bench.vault().state().file("first")->chunks);
}

TEST(Dedup, RepeatedBlocksStoreLessThanTheFileSize) {
  EngineOptions options = engine();
  options.zstd_level = 0;
  Bench bench(options);
  const Bytes block = random_bytes(64'000, 7);
  Bytes data;
  for (int i = 0; i < 16; ++i) {
    data.insert(data.end(), block.begin(), block.end());
  }

  const PutReport report = bench.put({bench.file("repeated", data)});

  EXPECT_LT(report.uploaded_bytes, data.size() / 4);
  EXPECT_EQ(pack_bytes(bench.vault().state()), report.uploaded_bytes);
}

TEST(Dedup, HasChunkIsTrueForStoredChunksOnly) {
  Bench bench;
  bench.put({bench.file("data", random_bytes(50'000, 8))});

  const FileEntry* entry = bench.vault().state().file("data");
  ASSERT_NE(entry, nullptr);
  ASSERT_FALSE(entry->chunks.empty());
  for (const ChunkId& id : entry->chunks) {
    EXPECT_TRUE(bench.vault().has_chunk(id));
  }
  EXPECT_FALSE(bench.vault().has_chunk(bench.vault().keys().chunk_id(random_bytes(100, 9))));
}

TEST(Compression, CompressibleDataUploadsFarFewerBytes) {
  Bench bench;
  const Bytes data = compressible_bytes(200'000);

  const PutReport report = bench.put({bench.file("log", data)});

  EXPECT_LT(report.uploaded_bytes, data.size() / 4);
  const FileEntry* entry = bench.vault().state().file("log");
  ASSERT_NE(entry, nullptr);
  for (const ChunkId& id : entry->chunks) {
    EXPECT_NE(bench.vault().state().find(id)->flags & kBlobCompressed, 0);
  }
}

TEST(Compression, LevelZeroStoresEverythingUncompressed) {
  EngineOptions options = engine();
  options.zstd_level = 0;
  Bench bench(options);
  const Bytes data = compressible_bytes(100'000);

  const PutReport report = bench.put({bench.file("log", data)});

  EXPECT_GE(report.uploaded_bytes, data.size());
  const FileEntry* entry = bench.vault().state().file("log");
  ASSERT_NE(entry, nullptr);
  for (const ChunkId& id : entry->chunks) {
    const BlobLoc* loc = bench.vault().state().find(id);
    EXPECT_EQ(loc->flags & kBlobCompressed, 0);
    EXPECT_EQ(loc->stored_size, loc->raw_size + kSealOverhead);
  }
}

TEST(Compression, RandomDataIsStoredUncompressedEvenWithZstd) {
  Bench bench;
  bench.put({bench.file("random", random_bytes(60'000, 10))});

  const FileEntry* entry = bench.vault().state().file("random");
  ASSERT_NE(entry, nullptr);
  for (const ChunkId& id : entry->chunks) {
    const BlobLoc* loc = bench.vault().state().find(id);
    EXPECT_EQ(loc->flags & kBlobCompressed, 0);
    EXPECT_EQ(loc->stored_size, loc->raw_size + kSealOverhead);
  }
}

TEST(Unchanged, SkippedWithoutBeingOpenedAndUploadNothing) {
  if (::geteuid() == 0) {
    GTEST_SKIP() << "root reads files whatever their mode";
  }
  Bench bench;
  const PutFile file = bench.file("same", random_bytes(20'000, 11));
  bench.put({file});
  const FileEntry before = *bench.vault().state().file("same");
  ASSERT_EQ(::chmod(file.path.c_str(), 0), 0);
  bench.chat().reset_counters();

  const PutReport report = bench.put({Bench::describe(file.path, "same")});

  EXPECT_EQ(report.unchanged, 1U);
  EXPECT_EQ(report.added + report.replaced, 0U);
  EXPECT_EQ(report.total_bytes, 20'000U);
  EXPECT_TRUE(report.failures.empty());
  EXPECT_EQ(report.packs, 0U);
  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.chat().calls(Call::kReplace), 0U);
  EXPECT_EQ(*bench.vault().state().file("same"), before);
}

TEST(Conflict, ChangedFileWithoutReplaceFailsAndUploadsNothing) {
  Bench bench;
  bench.put({bench.file("doc", random_bytes(2'000, 12))});
  bench.chat().reset_counters();

  const std::string message =
      error_of<VaultError>([&] { bench.put({bench.file("doc", random_bytes(3'000, 13), kMtime + 5)}); });

  EXPECT_EQ(message, "'doc' already exists in the vault with other content; pass --replace to overwrite it");
  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.chat().calls(Call::kReplace), 0U);
  EXPECT_EQ(bench.vault().state().file("doc")->size, 2'000U);
}

TEST(Conflict, NamesTheFirstConflictAndCountsTheOthers) {
  Bench bench;
  bench.put({bench.file("a", random_bytes(1'000, 14)), bench.file("b", random_bytes(1'000, 15)),
             bench.file("c", random_bytes(1'000, 16))});
  bench.chat().reset_counters();

  const std::string message = error_of<VaultError>([&] {
    bench.put({bench.file("new", random_bytes(1'000, 17)), bench.file("a", random_bytes(1'000, 14), kMtime + 1),
               bench.file("b", random_bytes(1'000, 15), kMtime + 1),
               bench.file("c", random_bytes(1'000, 16), kMtime + 1)});
  });

  EXPECT_EQ(message, "'a' already exists in the vault with other content; pass --replace to overwrite it (and 2 more)");
  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.vault().state().file("new"), nullptr);
}

TEST(Conflict, ANameThatWouldBeAFileAndADirectoryUploadsNothing) {
  Bench bench;
  bench.put({bench.file("d/a", random_bytes(1'000, 30))});
  bench.chat().reset_counters();
  PutFile nested = bench.file("nested", random_bytes(1'000, 31));
  nested.name = "d/a/b";

  const std::string message = error_of<VaultError>([&] { bench.put({nested}); });

  EXPECT_EQ(message, "'d/a/b' and 'd/a' cannot both be stored: 'd/a' would be a file and a directory");
  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.vault().state().file("d/a/b"), nullptr);
}

TEST(Conflict, ReplaceStoresTheNewContent) {
  Bench bench;
  bench.put({bench.file("doc", random_bytes(2'000, 18))});
  const Bytes fresh = random_bytes(7'000, 19);

  const PutReport report = bench.put({bench.file("doc", fresh, kMtime + 7)}, true);

  EXPECT_EQ(report.replaced, 1U);
  const FileEntry* entry = bench.vault().state().file("doc");
  ASSERT_NE(entry, nullptr);
  EXPECT_EQ(entry->size, fresh.size());
  EXPECT_EQ(entry->mtime_ns, kMtime + 7);
  const TempDir out;
  TransferProgress progress;
  bench.vault().get({{entry, out / "doc"}}, false, progress, {});
  EXPECT_EQ(testing::read_file(out / "doc"), fresh);
}

TEST(SourceFailure, RemovedFileIsReportedAndTheOthersAreStored) {
  Bench bench;
  const PutFile gone = bench.file("gone", random_bytes(5'000, 20));
  const PutFile kept = bench.file("kept", random_bytes(5'000, 21));
  std::filesystem::remove(gone.path);

  const PutReport report = bench.put({gone, kept});

  ASSERT_EQ(report.failures.size(), 1U);
  EXPECT_EQ(report.failures[0].first, "gone");
  EXPECT_TRUE(report.failures[0].second.starts_with("cannot open " + gone.path.string())) << report.failures[0].second;
  EXPECT_EQ(report.added, 1U);
  EXPECT_EQ(report.total_bytes, 5'000U);
  EXPECT_EQ(bench.vault().state().file("gone"), nullptr);
  EXPECT_NE(bench.vault().state().file("kept"), nullptr);
}

TEST(SourceFailure, FileWhoseSizeDiffersFromTheScanIsReported) {
  Bench bench;
  PutFile grown = bench.file("grown", random_bytes(5'000, 22));
  const PutFile kept = bench.file("kept", random_bytes(5'000, 23));
  grown.size = 4'000;

  const PutReport report = bench.put({grown, kept});

  ASSERT_EQ(report.failures.size(), 1U);
  EXPECT_EQ(report.failures[0].first, "grown");
  EXPECT_EQ(report.failures[0].second, grown.path.string() + " changed while it was being read; it was not stored");
  EXPECT_EQ(report.added, 1U);
  EXPECT_EQ(bench.vault().state().file("grown"), nullptr);
  EXPECT_NE(bench.vault().state().file("kept"), nullptr);
}

TEST(SourceFailure, ScannedDirectoryIsStoredUnderItsName) {
  Bench bench;
  bench.file("tree/a.txt", random_bytes(1'500, 24));
  bench.file("tree/sub/b.txt", random_bytes(2'500, 25));
  const std::vector<std::filesystem::path> paths{bench.path("tree")};

  const PutReport report = bench.put(scan_paths(paths, std::nullopt).files);

  EXPECT_EQ(report.added, 2U);
  EXPECT_TRUE(report.failures.empty());
  EXPECT_NE(bench.vault().state().file("tree/a.txt"), nullptr);
  EXPECT_NE(bench.vault().state().file("tree/sub/b.txt"), nullptr);
}

TEST(UploadFailure, RefusedSendFailsAndDeletesTheUploadedPacks) {
  Bench bench;
  bench.chat().fail(Call::kSend, 3);

  const std::string message = error_of<VaultError>([&] { bench.put({bench.file("data", random_bytes(300'000, 26))}); });

  EXPECT_EQ(message, "injected failure");
  EXPECT_GE(bench.chat().deleted().size(), 3U);
  EXPECT_TRUE(packs_in(bench.chat()).empty());
  EXPECT_EQ(bench.chat().calls(Call::kReplace), 0U);
  EXPECT_TRUE(bench.vault().state().packs().empty());
  EXPECT_EQ(bench.vault().state().file("data"), nullptr);
}

TEST(UploadFailure, CheckpointedPacksSurviveAndARetryUploadsOnlyWhatWasMissing) {
  EngineOptions options = engine();
  options.uploads = 1;
  options.checkpoint_packs = 1;
  Bench bench(options);
  const PutFile file = bench.file("data", random_bytes(300'000, 27));
  // The fifth send fails, but only after a checkpoint commit took effect.
  bench.chat().set_hook(Call::kSend, [&chat = bench.chat()](std::size_t n) {
    if (n == 5) {
      EXPECT_TRUE(wait_until([&] { return chat.applied(Call::kReplace) >= 1; }));
    }
  });
  bench.chat().fail(Call::kSend, 4);

  EXPECT_EQ(error_of<VaultError>([&] { bench.put({file}); }), "injected failure");

  const std::vector<PackRef> committed = bench.vault().state().packs();
  ASSERT_GE(committed.size(), 1U);
  EXPECT_LE(committed.size(), 4U);
  EXPECT_EQ(bench.vault().state().file("data"), nullptr);
  EXPECT_EQ(packs_in(bench.chat()).size(), committed.size());
  for (const PackRef& pack : committed) {
    EXPECT_TRUE(bench.chat().message(pack.message_id).has_value());
  }
  EXPECT_EQ(bench.reopen()->state().packs(), committed);

  bench.chat().heal();
  bench.chat().set_hook(Call::kSend, {});
  const std::uint64_t before = pack_bytes(bench.vault().state());
  const PutReport report = bench.put({file});

  EXPECT_EQ(report.added, 1U);
  EXPECT_EQ(report.uploaded_bytes, pack_bytes(bench.vault().state()) - before);
  EXPECT_LT(report.uploaded_bytes, file.size);
  const State& state = bench.vault().state();
  EXPECT_TRUE(std::equal(committed.begin(), committed.end(), state.packs().begin()));
  // No chunk is stored twice: the packs hold exactly one blob per distinct chunk.
  const FileEntry* entry = state.file("data");
  ASSERT_NE(entry, nullptr);
  const std::unordered_set<ChunkId, ChunkIdHash> distinct(entry->chunks.begin(), entry->chunks.end());
  std::uint64_t blobs = 0;
  for (const ChunkId& id : distinct) {
    blobs += state.find(id)->stored_size;
  }
  EXPECT_EQ(pack_bytes(state), blobs + state.packs().size() * kPackHeader.size());
}

TEST(UploadFailure, LostReplyOnTheFinalRootEditThrowsAndDeletesNothing) {
  Bench bench;
  bench.chat().fail(Call::kReplace, 0, Fault::kLoseReply);

  const std::string message = error_of<VaultError>([&] { bench.put({bench.file("data", random_bytes(100'000, 28))}); });

  EXPECT_EQ(message, "injected failure after the call took effect");
  EXPECT_TRUE(bench.chat().deleted().empty());
  EXPECT_FALSE(packs_in(bench.chat()).empty());
  // The edit took effect, so the next run sees the file.
  EXPECT_NE(bench.reopen()->state().file("data"), nullptr);
}

TEST(Cancel, StopBeforePutThrowsAndUploadsNothing) {
  Bench bench;
  std::stop_source stop;  // NOLINT(misc-const-correctness): request_stop() is not const in the standard
  stop.request_stop();

  EXPECT_THROW(bench.put({bench.file("data", random_bytes(100'000, 29))}, false, stop.get_token()), CancelledError);

  EXPECT_EQ(bench.chat().calls(Call::kSend), 0U);
  EXPECT_EQ(bench.chat().calls(Call::kReplace), 0U);
  EXPECT_EQ(bench.vault().state().file("data"), nullptr);
}

TEST(Cancel, StopDuringUploadsThrowsAndRemovesUncommittedPacks) {
  Bench bench;
  const PutFile file = bench.file("data", random_bytes(400'000, 30));
  const std::stop_source stop;
  // Two uploaders: a third send starts only after a pack was uploaded; it is stopped mid-way.
  bench.chat().set_delay(Call::kSend, std::chrono::milliseconds(20));
  bench.chat().set_hook(Call::kSend, [source = stop](std::size_t n) mutable {
    if (n == 3) {
      source.request_stop();
    }
  });

  EXPECT_THROW(bench.put({file}, false, stop.get_token()), CancelledError);

  EXPECT_FALSE(bench.chat().deleted().empty());
  EXPECT_TRUE(packs_in(bench.chat()).empty());
  EXPECT_EQ(bench.chat().calls(Call::kReplace), 0U);
  EXPECT_EQ(bench.vault().state().file("data"), nullptr);
}

class Concurrency : public ::testing::TestWithParam<unsigned> {};

TEST_P(Concurrency, SendsInFlightReachButNeverExceedUploads) {
  EngineOptions options = engine();
  options.uploads = GetParam();
  Bench bench(options);
  // The first sends wait for each other, so all upload slots are busy at once.
  bench.chat().set_hook(Call::kSend, [&chat = bench.chat(), uploads = GetParam()](std::size_t n) {
    if (n <= uploads) {
      EXPECT_TRUE(wait_until([&] { return chat.calls(Call::kSend) >= uploads; }));
    }
  });

  const PutReport report = bench.put({bench.file("data", random_bytes(400'000, 31))});

  ASSERT_GT(report.packs, std::size_t{GetParam()} * 2);
  EXPECT_EQ(bench.chat().max_in_flight(Call::kSend), GetParam());
}

INSTANTIATE_TEST_SUITE_P(Uploads, Concurrency, ::testing::Values(1U, 3U));

}  // namespace
}  // namespace tgvault
