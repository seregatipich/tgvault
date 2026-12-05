#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/crypto.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;

constexpr std::string_view kWhat = "the test delta";
constexpr std::string_view kBadParts = "' is not a valid name: use a relative path without empty, '.' or '..' parts";

ChunkId id_of(std::uint8_t fill) {
  ChunkId id{};
  id.fill(fill);
  return id;
}

PackRef pack(std::int64_t message_id, std::uint64_t size) {
  return {.message_id = message_id, .file_id = "file-" + std::to_string(message_id), .size = size, .created = 1000};
}

BlobLoc loc(std::uint32_t pack_number, std::uint64_t offset, std::uint32_t stored_size, std::uint32_t raw_size) {
  return {.pack = pack_number, .offset = offset, .stored_size = stored_size, .raw_size = raw_size, .flags = 0};
}

FileEntry entry(std::string name, std::vector<ChunkId> chunks, std::uint64_t size) {
  return {.name = std::move(name),
          .size = size,
          .mtime_ns = -5'000'000'001,
          .mode = 0755,
          .added = 1'700'000'000,
          .chunks = std::move(chunks)};
}

/// Packs 0 and 1 holding chunks 1..3 (raw sizes 100, 200, 300) and two files.
Delta base_delta() {
  Delta delta;
  delta.packs = {pack(10, 1000), pack(11, 400)};
  delta.blobs = {{id_of(1), loc(0, 0, 120, 100)}, {id_of(2), loc(0, 120, 220, 200)}, {id_of(3), loc(1, 0, 400, 300)}};
  delta.files.emplace("a/one", entry("a/one", {id_of(1), id_of(2)}, 300));
  delta.files.emplace("two", entry("two", {id_of(3)}, 300));
  return delta;
}

/// Pack 2 holding chunk 4 (raw size 50); replaces "a/one", removes "two", adds "a/three".
Delta next_delta() {
  Delta delta;
  delta.first_pack = 2;
  delta.packs = {pack(12, 80)};
  delta.blobs = {{id_of(4), loc(2, 10, 70, 50)}};
  delta.files.emplace("a/one", entry("a/one", {id_of(4), id_of(1)}, 150));
  delta.files.emplace("two", std::nullopt);
  delta.files.emplace("a/three", entry("a/three", {id_of(3)}, 300));
  return delta;
}

Bytes written(const Delta& delta) {
  Writer writer;
  delta.write(writer);
  return std::move(writer).take();
}

Delta read_back(const Bytes& data) {
  Reader reader(data, kWhat);
  Delta delta = Delta::read(reader);
  reader.expect_end();
  return delta;
}

std::string read_error(const Bytes& data) {
  return error_of<IntegrityError>([&] { (void)read_back(data); });
}

bool read_fails(const Bytes& data) {
  try {
    (void)read_back(data);
  } catch (const IntegrityError&) {
    return true;
  }
  return false;
}

std::string malformed(std::string_view why) {
  return std::string(kWhat) + " is malformed: " + std::string(why);
}

void expect_same_delta(const Delta& actual, const Delta& expected) {
  EXPECT_EQ(actual.first_pack, expected.first_pack);
  EXPECT_EQ(actual.packs, expected.packs);
  EXPECT_EQ(actual.blobs, expected.blobs);
  EXPECT_EQ(actual.files, expected.files);
}

/// Where `state` stores each of `ids`, nullopt for a chunk it does not index.
std::vector<std::optional<BlobLoc>> locations_of(const State& state, const std::vector<ChunkId>& ids) {
  std::vector<std::optional<BlobLoc>> out;
  out.reserve(ids.size());
  for (const ChunkId& id : ids) {
    const BlobLoc* found = state.find(id);
    out.push_back(found == nullptr ? std::nullopt : std::optional<BlobLoc>(*found));
  }
  return out;
}

void expect_same_state(const State& actual, const State& expected, const std::vector<ChunkId>& ids) {
  EXPECT_EQ(actual.packs(), expected.packs());
  EXPECT_EQ(actual.files(), expected.files());
  EXPECT_EQ(actual.chunk_count(), expected.chunk_count());
  EXPECT_EQ(locations_of(actual, ids), locations_of(expected, ids));
}

std::vector<std::string> names_of(const std::vector<const FileEntry*>& entries) {
  std::vector<std::string> names;
  names.reserve(entries.size());
  for (const FileEntry* file : entries) {
    names.push_back(file->name);
  }
  return names;
}

/// A delta header with no packs and no blobs, written by hand to build malformed input.
Writer header_without_blobs() {
  Writer out;
  out.uvarint(0);
  out.uvarint(0);
  out.uvarint(0);
  return out;
}

// validate_name

TEST(ValidateName, AcceptsRelativeNames) {
  for (const std::string_view name :
       {"a", "file.txt", "dir/sub/file.txt", ".hidden", "...", "a/..b/c.", "name with spaces", "папка/файл"}) {
    EXPECT_NO_THROW(validate_name(name)) << name;
  }
}

TEST(ValidateName, AcceptsExactly4096Bytes) {
  EXPECT_NO_THROW(validate_name(std::string(4096, 'x')));
}

TEST(ValidateName, RejectsAnEmptyName) {
  EXPECT_EQ(error_of<VaultError>([] { validate_name(""); }), "a name in the vault must not be empty");
}

TEST(ValidateName, RejectsAbsoluteAndDotNames) {
  for (const std::string_view name : {"/abs", "/", ".", "..", "./a", "a/.", "../a", "a/../b", "a/.."}) {
    EXPECT_EQ(error_of<VaultError>([&] { validate_name(name); }), "'" + std::string(name) + std::string(kBadParts))
        << name;
  }
}

TEST(ValidateName, RejectsEmptyParts) {
  for (const std::string_view name : {"a//b", "a/", "a/b/", "//"}) {
    EXPECT_EQ(error_of<VaultError>([&] { validate_name(name); }), "'" + std::string(name) + std::string(kBadParts))
        << name;
  }
}

TEST(ValidateName, RejectsControlCharacters) {
  for (const std::string& name :
       {std::string("a\nb"), std::string("tab\there"), std::string("del\x7f"), std::string("\x1f")}) {
    EXPECT_EQ(error_of<VaultError>([&] { validate_name(name); }), "'" + name + "' contains a control character");
  }
}

TEST(ValidateName, RejectsANulByte) {
  // what() is a C string, so the message is cut at the NUL; only the rejection is checked.
  EXPECT_THROW(validate_name(std::string("nul\0x", 5)), VaultError);
}

TEST(ValidateName, RejectsNamesOver4096Bytes) {
  const std::string name(4097, 'x');
  EXPECT_EQ(error_of<VaultError>([&] { validate_name(name); }),
            "'" + name.substr(0, 200) + "...' is longer than 4096 bytes");
}

// Delta serialization

TEST(Delta, WriteReadRoundTrips) {
  for (const Delta& delta : {base_delta(), next_delta(), Delta{}}) {
    expect_same_delta(read_back(written(delta)), delta);
  }
}

TEST(Delta, RoundTripsExtremeValues) {
  Delta delta;
  delta.first_pack = 0xffff'fff0;
  delta.packs = {PackRef{
      .message_id = -1, .file_id = "", .size = ~std::uint64_t{0}, .created = std::numeric_limits<std::int64_t>::min()}};
  delta.blobs = {{id_of(0xff), BlobLoc{.pack = 0xffff'ffff,
                                       .offset = ~std::uint64_t{0},
                                       .stored_size = 0xffff'ffff,
                                       .raw_size = 0xffff'ffff,
                                       .flags = kBlobCompressed}}};
  delta.files.emplace("x", FileEntry{.name = "x",
                                     .size = 0,
                                     .mtime_ns = std::numeric_limits<std::int64_t>::min(),
                                     .mode = 07777,
                                     .added = std::numeric_limits<std::int64_t>::max(),
                                     .chunks = {}});
  expect_same_delta(read_back(written(delta)), delta);
}

TEST(Delta, EmptyIsTrueOnlyWithoutPacksBlobsAndFiles) {
  EXPECT_TRUE(Delta{}.empty());
  Delta only_first_pack;
  only_first_pack.first_pack = 3;
  EXPECT_TRUE(only_first_pack.empty());
  EXPECT_FALSE(base_delta().empty());
  Delta only_removal;
  only_removal.files.emplace("gone", std::nullopt);
  EXPECT_FALSE(only_removal.empty());
}

TEST(Delta, ReadRejectsEveryTruncation) {
  const Bytes data = written(base_delta());
  for (std::size_t size = 0; size < data.size(); ++size) {
    const Bytes truncated(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(size));
    EXPECT_TRUE(read_fails(truncated)) << "size " << size;
  }
}

TEST(Delta, ReadRejectsUnknownBlobFlags) {
  Writer out;
  out.uvarint(0);
  out.uvarint(0);
  out.uvarint(1);
  out.raw(id_of(1));
  for (const std::uint64_t field : std::vector<std::uint64_t>{0, 0, 10, 10}) {
    out.uvarint(field);
  }
  out.u8(2);
  out.uvarint(0);
  EXPECT_EQ(read_error(std::move(out).take()), malformed("a blob has unknown flags"));
}

TEST(Delta, ReadRejectsAnUnknownFileRecordKind) {
  Writer out = header_without_blobs();
  out.uvarint(1);
  out.str("name");
  out.u8(2);
  EXPECT_EQ(read_error(std::move(out).take()), malformed("a file record has an unknown kind"));
}

TEST(Delta, ReadRejectsAFileListedTwice) {
  Writer out = header_without_blobs();
  out.uvarint(2);
  out.str("same");
  out.u8(0);
  out.str("same");
  out.u8(0);
  EXPECT_EQ(read_error(std::move(out).take()), malformed("a file is listed twice"));
}

TEST(Delta, ReadRejectsCountsLargerThanTheInput) {
  Writer packs;
  packs.uvarint(0);
  packs.uvarint(1'000'000);
  EXPECT_THROW((void)read_back(std::move(packs).take()), IntegrityError);

  Writer chunks = header_without_blobs();
  chunks.uvarint(1);
  chunks.str("f");
  chunks.u8(1);
  for (const std::uint64_t field : std::vector<std::uint64_t>{0, 0, 0, 0}) {
    chunks.uvarint(field);
  }
  chunks.uvarint(1'000'000);
  EXPECT_THROW((void)read_back(std::move(chunks).take()), IntegrityError);
}

TEST(Delta, ReadRejectsAFirstPackOver32Bits) {
  Writer out;
  out.uvarint(std::uint64_t{1} << 32U);
  out.uvarint(0);
  out.uvarint(0);
  out.uvarint(0);
  EXPECT_THROW((void)read_back(std::move(out).take()), IntegrityError);
}

/// The file entry "f" with `mode`, after a write and read.
FileEntry round_trip_mode(std::uint32_t mode) {
  Delta delta;
  FileEntry file = entry("f", {}, 0);
  file.mode = mode;
  delta.files.emplace("f", file);
  return read_back(written(delta)).files.at("f").value_or(FileEntry{});
}

TEST(Delta, ReadDropsModeBitsAbove07777) {
  EXPECT_EQ(round_trip_mode(0100644).mode, 0644U);
  EXPECT_EQ(round_trip_mode(0xffff'ffff).mode, 07777U);
  EXPECT_EQ(round_trip_mode(04755).mode, 04755U);
}

TEST(Delta, ReadFillsTheEntryNameFromTheRecord) {
  Delta delta;
  delta.files.emplace("dir/f", entry("", {}, 0));
  EXPECT_EQ(read_back(written(delta)).files.at("dir/f").value_or(FileEntry{}).name, "dir/f");
}

// merge and rebase

TEST(Delta, MergeConcatenatesPacksAndBlobs) {
  Delta merged = base_delta();
  merged.merge(next_delta());
  EXPECT_EQ(merged.first_pack, 0U);
  EXPECT_EQ(merged.packs, (std::vector<PackRef>{pack(10, 1000), pack(11, 400), pack(12, 80)}));
  ASSERT_EQ(merged.blobs.size(), 4U);
  EXPECT_EQ(merged.blobs[3].first, id_of(4));
  EXPECT_EQ(merged.blobs[3].second, loc(2, 10, 70, 50));
}

TEST(Delta, MergeLetsLaterFileChangesWin) {
  Delta merged = base_delta();
  merged.merge(next_delta());
  ASSERT_EQ(merged.files.size(), 3U);
  EXPECT_EQ(merged.files.at("a/one"), entry("a/one", {id_of(4), id_of(1)}, 150));
  EXPECT_EQ(merged.files.at("a/three"), entry("a/three", {id_of(3)}, 300));
}

TEST(Delta, MergeKeepsARemovalAsNullopt) {
  Delta merged = base_delta();
  merged.merge(next_delta());
  ASSERT_TRUE(merged.files.contains("two"));
  EXPECT_FALSE(merged.files.at("two").has_value());
}

TEST(Delta, MergedDeltaAppliesLikeBothDeltas) {
  State one_by_one;
  one_by_one.apply(base_delta());
  one_by_one.apply(next_delta());
  Delta merged = base_delta();
  merged.merge(next_delta());
  State at_once;
  at_once.apply(merged);
  expect_same_state(at_once, one_by_one, {id_of(1), id_of(2), id_of(3), id_of(4)});
  EXPECT_EQ(at_once.file("two"), nullptr);
}

TEST(Delta, MergeRejectsOutOfOrderChanges) {
  for (const std::uint32_t first_pack : {0U, 1U, 3U}) {
    Delta base = base_delta();
    Delta later = next_delta();
    later.first_pack = first_pack;
    EXPECT_EQ(error_of<IntegrityError>([&] { base.merge(later); }), "catalog changes are out of order")
        << "first_pack " << first_pack;
  }
}

TEST(Delta, RebaseRenumbersTheDeltasOwnPacks) {
  Delta delta;
  delta.first_pack = 2;
  delta.packs = {pack(1, 100), pack(2, 100)};
  delta.blobs = {{id_of(1), loc(2, 0, 10, 10)}, {id_of(2), loc(3, 0, 10, 10)}, {id_of(3), loc(0, 0, 10, 10)}};
  delta.rebase(5);
  EXPECT_EQ(delta.first_pack, 5U);
  EXPECT_EQ(delta.blobs[0].second.pack, 5U);
  EXPECT_EQ(delta.blobs[1].second.pack, 6U);
  EXPECT_EQ(delta.blobs[2].second.pack, 0U);
}

TEST(Delta, RebasedDeltaAppliesAfterAnotherWritersPacks) {
  State state;
  state.apply(base_delta());
  Delta other;
  other.first_pack = 2;
  other.packs = {pack(20, 10)};
  Delta mine = next_delta();
  state.apply(other);
  EXPECT_THROW(state.check(mine), IntegrityError);
  mine.rebase(3);
  state.apply(mine);
  ASSERT_NE(state.find(id_of(4)), nullptr);
  EXPECT_EQ(state.find(id_of(4))->pack, 3U);
}

// State::check

TEST(State, CheckAcceptsAConsistentDelta) {
  State state;
  EXPECT_NO_THROW(state.check(base_delta()));
  state.apply(base_delta());
  EXPECT_NO_THROW(state.check(next_delta()));
}

TEST(State, CheckRejectsAFirstPackThatIsNotThePackCount) {
  State state;
  state.apply(base_delta());
  for (const std::uint32_t first_pack : {0U, 1U, 3U}) {
    Delta delta = next_delta();
    delta.rebase(first_pack);
    EXPECT_EQ(error_of<IntegrityError>([&] { state.check(delta); }),
              "the catalog is inconsistent: its pack numbering has a gap")
        << "first_pack " << first_pack;
  }
}

TEST(State, CheckRejectsABlobInAnUnknownPack) {
  Delta delta = base_delta();
  delta.blobs.emplace_back(id_of(9), loc(2, 0, 1, 1));
  EXPECT_EQ(error_of<IntegrityError>([&] { State{}.check(delta); }),
            "the catalog is inconsistent: a blob lies outside its pack");
}

TEST(State, CheckRejectsABlobPastItsPacksEnd) {
  for (const BlobLoc& outside :
       {loc(1, 0, 401, 1), loc(1, 1, 400, 1), loc(1, 401, 0, 1), loc(1, ~std::uint64_t{0}, 2, 1)}) {
    Delta delta = base_delta();
    delta.blobs.emplace_back(id_of(9), outside);
    EXPECT_EQ(error_of<IntegrityError>([&] { State{}.check(delta); }),
              "the catalog is inconsistent: a blob lies outside its pack")
        << outside.offset << "+" << outside.stored_size;
  }
}

TEST(State, CheckAcceptsABlobThatEndsExactlyAtItsPacksEnd) {
  Delta delta = base_delta();
  delta.blobs.emplace_back(id_of(9), loc(0, 1000, 0, 0));
  delta.blobs.emplace_back(id_of(8), loc(0, 0, 1000, 0));
  EXPECT_NO_THROW(State{}.check(delta));
}

TEST(State, CheckRejectsAFileNamingAnUnknownChunk) {
  Delta delta = base_delta();
  delta.files.emplace("bad", entry("bad", {id_of(1), id_of(9)}, 100));
  EXPECT_EQ(error_of<IntegrityError>([&] { State{}.check(delta); }),
            "the catalog is inconsistent: 'bad' uses a chunk that is not stored");
}

TEST(State, CheckAcceptsChunksIndexedByEarlierDeltas) {
  State state;
  state.apply(base_delta());
  Delta delta;
  delta.first_pack = 2;
  delta.files.emplace("reuse", entry("reuse", {id_of(3), id_of(1), id_of(3)}, 700));
  EXPECT_NO_THROW(state.check(delta));
}

TEST(State, CheckRejectsChunksThatDoNotAddUpToTheSize) {
  Delta delta = base_delta();
  delta.files.emplace("short", entry("short", {id_of(1)}, 101));
  EXPECT_EQ(error_of<IntegrityError>([&] { State{}.check(delta); }),
            "the catalog is inconsistent: the chunks of 'short' do not add up to its size");
}

TEST(State, DuplicateChunkKeepsItsFirstLocation) {
  // The header documents duplicates as accepted, not rejected: the first location wins, both
  // inside one delta and across deltas.
  Delta delta = base_delta();
  delta.blobs.emplace_back(id_of(1), loc(1, 0, 50, 100));
  State state;
  state.apply(delta);
  EXPECT_EQ(state.chunk_count(), 3U);
  EXPECT_EQ(*state.find(id_of(1)), loc(0, 0, 120, 100));

  Delta again;
  again.first_pack = 2;
  again.packs = {pack(30, 500)};
  again.blobs = {{id_of(2), loc(2, 0, 500, 200)}};
  state.apply(again);
  EXPECT_EQ(state.chunk_count(), 3U);
  EXPECT_EQ(*state.find(id_of(2)), loc(0, 120, 220, 200));
}

// State::apply and queries

TEST(State, ApplyLeavesTheStateUnchangedWhenItThrows) {
  State state;
  state.apply(base_delta());
  Delta bad = next_delta();
  bad.files.emplace("broken", entry("broken", {id_of(9)}, 1));
  State before;
  before.apply(base_delta());
  EXPECT_THROW(state.apply(bad), IntegrityError);
  expect_same_state(state, before, {id_of(1), id_of(2), id_of(3), id_of(4)});
  EXPECT_EQ(state.find(id_of(4)), nullptr);
  EXPECT_NE(state.file("two"), nullptr);
}

TEST(State, ApplyAddsReplacesAndRemovesFiles) {
  State state;
  state.apply(base_delta());
  state.apply(next_delta());
  ASSERT_NE(state.file("a/one"), nullptr);
  EXPECT_EQ(*state.file("a/one"), entry("a/one", {id_of(4), id_of(1)}, 150));
  EXPECT_EQ(state.file("two"), nullptr);
  ASSERT_NE(state.file("a/three"), nullptr);
  EXPECT_EQ(state.file("a/three")->size, 300U);
  EXPECT_EQ(state.file("missing"), nullptr);
}

TEST(State, RemovingAnUnknownFileIsANoOp) {
  State state;
  state.apply(base_delta());
  Delta removal;
  removal.first_pack = 2;
  removal.files.emplace("never-stored", std::nullopt);
  state.apply(removal);
  EXPECT_EQ(state.files().size(), 2U);
}

TEST(State, FindLocatesIndexedChunks) {
  State state;
  state.apply(base_delta());
  ASSERT_NE(state.find(id_of(3)), nullptr);
  EXPECT_EQ(*state.find(id_of(3)), loc(1, 0, 400, 300));
  EXPECT_EQ(state.find(id_of(4)), nullptr);
}

TEST(State, FilesUnderMatchesThePrefixInNameOrder) {
  Delta delta;
  delta.packs = {pack(1, 100)};
  delta.blobs = {{id_of(1), loc(0, 0, 10, 10)}};
  for (const std::string name : {"a/z", "ab/c", "a/b", "a", "a/b/c", "b/a", "a0"}) {
    delta.files.emplace(name, entry(name, {id_of(1)}, 10));
  }
  State state;
  state.apply(delta);
  EXPECT_EQ(names_of(state.files_under("a/")), (std::vector<std::string>{"a/b", "a/b/c", "a/z"}));
  EXPECT_EQ(names_of(state.files_under("a")), (std::vector<std::string>{"a", "a/b", "a/b/c", "a/z", "a0", "ab/c"}));
  EXPECT_EQ(names_of(state.files_under("")),
            (std::vector<std::string>{"a", "a/b", "a/b/c", "a/z", "a0", "ab/c", "b/a"}));
  EXPECT_TRUE(state.files_under("c/").empty());
  EXPECT_TRUE(state.files_under("a/b/c/").empty());
}

TEST(State, ChunkCountAndStatsSumTheCatalog) {
  State state;
  EXPECT_EQ(state.chunk_count(), 0U);
  const CatalogStats empty = state.stats();
  EXPECT_EQ(empty.files, 0U);
  EXPECT_EQ(empty.file_bytes, 0U);
  EXPECT_EQ(empty.packs, 0U);
  EXPECT_EQ(empty.stored_bytes, 0U);

  state.apply(base_delta());
  state.apply(next_delta());
  EXPECT_EQ(state.chunk_count(), 4U);
  const CatalogStats stats = state.stats();
  EXPECT_EQ(stats.files, 2U);
  EXPECT_EQ(stats.file_bytes, 450U);
  EXPECT_EQ(stats.packs, 3U);
  EXPECT_EQ(stats.stored_bytes, 1480U);
}

// Snapshot

TEST(State, SnapshotReadBackAsADeltaGivesAnEqualState) {
  State state;
  state.apply(base_delta());
  state.apply(next_delta());
  Writer writer;
  state.write_snapshot(writer);
  const Delta snapshot = read_back(writer.data());
  EXPECT_EQ(snapshot.first_pack, 0U);
  EXPECT_EQ(snapshot.packs, state.packs());
  for (const auto& [name, file] : snapshot.files) {
    EXPECT_TRUE(file.has_value()) << name;
  }
  State copy;
  copy.apply(snapshot);
  expect_same_state(copy, state, {id_of(1), id_of(2), id_of(3), id_of(4)});
}

TEST(State, SnapshotOfAnEmptyStateIsAnEmptyDelta) {
  Writer writer;
  State{}.write_snapshot(writer);
  EXPECT_EQ(writer.data(), written(Delta{}));
  EXPECT_TRUE(read_back(writer.data()).empty());
}

// File and directory names.

/// A delta that adds the empty files `added` and removes `removed`.
Delta names_delta(const std::vector<std::string>& added, const std::vector<std::string>& removed = {}) {
  Delta delta;
  for (const std::string& name : added) {
    FileEntry file;
    file.name = name;
    delta.files.emplace(name, std::move(file));
  }
  for (const std::string& name : removed) {
    delta.files.emplace(name, std::nullopt);
  }
  return delta;
}

State state_with(const std::vector<std::string>& names) {
  State state;
  state.apply(names_delta(names));
  return state;
}

std::string both_message(std::string_view name, std::string_view other, std::string_view both) {
  return "'" + std::string(name) + "' and '" + std::string(other) + "' cannot both be stored: '" + std::string(both) +
         "' would be a file and a directory";
}

TEST(CheckNames, AFileUnderAStoredFileIsRefused) {
  const State state = state_with({"d/a"});
  EXPECT_EQ(error_of<VaultError>([&] { state.check_names(names_delta({"d/a/b"})); }),
            both_message("d/a/b", "d/a", "d/a"));
}

TEST(CheckNames, AFileUnderADeeperStoredAncestorIsRefused) {
  const State state = state_with({"d"});
  EXPECT_EQ(error_of<VaultError>([&] { state.check_names(names_delta({"d/a/b/c"})); }),
            both_message("d/a/b/c", "d", "d"));
}

TEST(CheckNames, AFileNamedLikeAStoredDirectoryIsRefused) {
  const State state = state_with({"d/a/b/c"});
  EXPECT_EQ(error_of<VaultError>([&] { state.check_names(names_delta({"d/a"})); }),
            both_message("d/a", "d/a/b/c", "d/a"));
}

TEST(CheckNames, BothNamesInOneDeltaAreRefused) {
  EXPECT_EQ(error_of<VaultError>([&] { State().check_names(names_delta({"d/a", "d/a/b"})); }),
            both_message("d/a", "d/a/b", "d/a"));
}

TEST(CheckNames, RemovalsInTheDeltaClearTheWay) {
  EXPECT_NO_THROW(state_with({"d/a"}).check_names(names_delta({"d/a/b"}, {"d/a"})));
  EXPECT_NO_THROW(state_with({"d/a/b", "d/a/c"}).check_names(names_delta({"d/a"}, {"d/a/b", "d/a/c"})));
  EXPECT_EQ(error_of<VaultError>([&] { state_with({"d/a/b", "d/a/c"}).check_names(names_delta({"d/a"}, {"d/a/b"})); }),
            both_message("d/a", "d/a/c", "d/a"));
}

TEST(CheckNames, NamesThatOnlyShareAPrefixDoNotConflict) {
  EXPECT_NO_THROW(state_with({"d/a"}).check_names(names_delta({"d/ab", "d/a.txt", "d/a-b/c"})));
  EXPECT_NO_THROW(state_with({"d/ab/c", "d/a-b/c"}).check_names(names_delta({"d/a"})));
}

TEST(CheckNames, ReplacingAFileOrRemovingOneIsFine) {
  const State state = state_with({"d/a", "e/f"});
  EXPECT_NO_THROW(state.check_names(names_delta({"d/a"}, {"e/f"})));
}

TEST(CheckNames, ApplyStillLoadsACatalogThatBreaksTheRule) {
  State state;
  state.apply(names_delta({"d/a", "d/a/b"}));
  EXPECT_EQ(state.files().size(), 2U);
}

}  // namespace
}  // namespace tgvault
