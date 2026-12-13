#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/catalog.hpp>
#include <tgvault/chunker.hpp>
#include <tgvault/crypto.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/formats.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::random_bytes;
using testing::test_keys;

constexpr std::size_t kRootHeaderSize = 22;
constexpr std::string_view kNotARoot = "the pinned document is not a tgvault root of this version";
constexpr std::string_view kWrongPassphrase = "cannot decrypt the vault root: wrong passphrase or damaged data";

const VaultKeys& keys() {
  static const VaultKeys cached = test_keys();
  return cached;
}

Bytes text_bytes(std::string_view text) {
  const ByteView view = as_bytes(text);
  return {view.begin(), view.end()};
}

/// Highly compressible data, so zstd always pays.
Bytes repetitive_bytes(std::size_t size) {
  Bytes out(size);
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = static_cast<std::uint8_t>('a' + (i % 7));
  }
  return out;
}

BlobLoc loc_of(const SealedBlob& blob) {
  return {.pack = 0,
          .offset = 0,
          .stored_size = static_cast<std::uint32_t>(blob.data.size()),
          .raw_size = blob.raw_size,
          .flags = blob.flags};
}

std::string blob_auth_error(const ChunkId& id) {
  return "chunk " + to_hex(ByteView(id).first(8)) + " failed authentication (the pack is damaged or was tampered with)";
}

std::string segment_auth_error(std::uint64_t seq) {
  return "catalog segment " + std::to_string(seq) + " failed authentication (damaged, tampered or from another vault)";
}

VaultId vault_id(std::uint8_t fill) {
  VaultId id{};
  id.fill(fill);
  return id;
}

ChunkId fake_id(std::uint8_t fill) {
  ChunkId id{};
  id.fill(fill);
  return id;
}

FileEntry entry(std::string name, std::vector<ChunkId> chunks, std::uint64_t size) {
  return {.name = std::move(name),
          .size = size,
          .mtime_ns = 1'700'000'000'123'456'789,
          .mode = 0644,
          .added = 1'700'000'100,
          .chunks = std::move(chunks)};
}

/// Two packs with three blobs and two files.
Delta first_delta() {
  Delta delta;
  delta.packs = {PackRef{.message_id = 10, .file_id = "pack-a", .size = 1000, .created = 1'700'000'000},
                 PackRef{.message_id = 11, .file_id = "pack-b", .size = 500, .created = 1'700'000'001}};
  delta.blobs = {{fake_id(1), BlobLoc{.pack = 0, .offset = 5, .stored_size = 300, .raw_size = 400, .flags = 1}},
                 {fake_id(2), BlobLoc{.pack = 0, .offset = 305, .stored_size = 600, .raw_size = 572, .flags = 0}},
                 {fake_id(3), BlobLoc{.pack = 1, .offset = 5, .stored_size = 200, .raw_size = 172, .flags = 0}}};
  delta.files.emplace("docs/a.txt", entry("docs/a.txt", {fake_id(1), fake_id(2)}, 972));
  delta.files.emplace("b.bin", entry("b.bin", {fake_id(3), fake_id(3)}, 344));
  return delta;
}

/// One more pack; replaces one file, removes the other and adds a third.
Delta second_delta() {
  Delta delta;
  delta.first_pack = 2;
  delta.packs = {PackRef{.message_id = 12, .file_id = "pack-c", .size = 100, .created = 1'700'000'002}};
  delta.blobs = {{fake_id(4), BlobLoc{.pack = 2, .offset = 5, .stored_size = 90, .raw_size = 62, .flags = 0}}};
  delta.files.emplace("docs/a.txt", entry("docs/a.txt", {fake_id(4)}, 62));
  delta.files.emplace("b.bin", std::nullopt);
  delta.files.emplace("c", entry("c", {fake_id(1)}, 400));
  return delta;
}

void expect_same_delta(const Delta& actual, const Delta& expected) {
  EXPECT_EQ(actual.first_pack, expected.first_pack);
  EXPECT_EQ(actual.packs, expected.packs);
  EXPECT_EQ(actual.blobs, expected.blobs);
  EXPECT_EQ(actual.files, expected.files);
}

/// Where `state` stores the chunks of first_delta() and second_delta(), nullopt when missing.
std::vector<std::optional<BlobLoc>> locations_of(const State& state) {
  std::vector<std::optional<BlobLoc>> out;
  for (const std::uint8_t n : std::vector<std::uint8_t>{1, 2, 3, 4}) {
    const BlobLoc* found = state.find(fake_id(n));
    out.push_back(found == nullptr ? std::nullopt : std::optional<BlobLoc>(*found));
  }
  return out;
}

RootData sample_root() {
  RootData data;
  data.vault_id = vault_id(0x5a);
  data.generation = 42;
  data.created = 1'700'000'000;
  data.chunk_params = {.min_size = 1024, .avg_size = 4096, .max_size = 16384};
  data.next_seq = 3;
  data.segments = {SegmentRef{.seq = 0, .message_id = 100, .file_id = "seg-0", .file_unique_id = "u0", .size = 1234},
                   SegmentRef{.seq = 2, .message_id = -7, .file_id = "seg-2", .file_unique_id = "u2", .size = 99}};
  data.tail = first_delta();
  return data;
}

// Blobs

TEST(Blob, CompressibleChunkIsCompressedAndRoundTrips) {
  const Bytes chunk = repetitive_bytes(8192);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  EXPECT_EQ(blob.id, id);
  EXPECT_EQ(blob.raw_size, chunk.size());
  EXPECT_EQ(blob.flags, kBlobCompressed);
  EXPECT_LT(blob.data.size(), chunk.size());
  EXPECT_EQ(open_blob(keys(), id, loc_of(blob), blob.data), chunk);
}

TEST(Blob, LevelZeroStoresTheChunkAndRoundTrips) {
  const Bytes chunk = repetitive_bytes(8192);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 0);
  EXPECT_EQ(blob.flags, 0);
  EXPECT_EQ(blob.data.size(), chunk.size() + kSealOverhead);
  EXPECT_EQ(open_blob(keys(), id, loc_of(blob), blob.data), chunk);
}

TEST(Blob, IncompressibleChunkIsStoredWithoutTheCompressedFlag) {
  const Bytes chunk = random_bytes(8192, 1);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  EXPECT_EQ(blob.flags & kBlobCompressed, 0);
  EXPECT_EQ(blob.data.size(), chunk.size() + kSealOverhead);
  EXPECT_EQ(open_blob(keys(), id, loc_of(blob), blob.data), chunk);
}

TEST(Blob, EmptyChunkRoundTrips) {
  const Bytes chunk;
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  EXPECT_EQ(open_blob(keys(), id, loc_of(blob), blob.data), chunk);
}

TEST(Blob, TamperedDataFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  for (const std::size_t at : {std::size_t{0}, blob.data.size() / 2, blob.data.size() - 1}) {
    Bytes tampered = blob.data;
    tampered[at] ^= 0x01U;
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc_of(blob), tampered); }),
              blob_auth_error(id))
        << "byte " << at;
  }
}

TEST(Blob, TruncatedDataFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  BlobLoc loc = loc_of(blob);
  loc.stored_size -= 1;
  const ByteView truncated = ByteView(blob.data).first(loc.stored_size);
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc, truncated); }), blob_auth_error(id));
}

TEST(Blob, StoredSizeMismatchFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  BlobLoc loc = loc_of(blob);
  loc.stored_size += 1;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc, blob.data); }), blob_auth_error(id));
}

TEST(Blob, RawSizeMismatchFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  BlobLoc loc = loc_of(blob);
  loc.raw_size += 1;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc, blob.data); }), blob_auth_error(id));
}

TEST(Blob, FlagsMismatchFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob compressed = seal_blob(keys(), id, chunk, 3);
  BlobLoc loc = loc_of(compressed);
  loc.flags = 0;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc, compressed.data); }), blob_auth_error(id));

  const SealedBlob stored = seal_blob(keys(), id, chunk, 0);
  loc = loc_of(stored);
  loc.flags = kBlobCompressed;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc, stored.data); }), blob_auth_error(id));
}

TEST(Blob, BlobOfAnotherChunkFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(keys(), id, chunk, 3);
  const ChunkId other = keys().chunk_id(random_bytes(16, 2));
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), other, loc_of(blob), blob.data); }),
            blob_auth_error(other));
}

TEST(Blob, BlobSealedWithAnotherKeyFailsAuthentication) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId id = keys().chunk_id(chunk);
  const SealedBlob blob = seal_blob(test_keys("another passphrase"), id, chunk, 3);
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), id, loc_of(blob), blob.data); }),
            blob_auth_error(id));
}

TEST(Blob, ContentThatDoesNotHashToItsIdIsRejected) {
  const Bytes chunk = repetitive_bytes(4096);
  const ChunkId wrong_id = keys().chunk_id(text_bytes("something else"));
  for (const int level : {0, 3}) {
    const SealedBlob blob = seal_blob(keys(), wrong_id, chunk, level);
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_blob(keys(), wrong_id, loc_of(blob), blob.data); }),
              "chunk " + to_hex(ByteView(wrong_id).first(8)) + " does not match its id")
        << "level " << level;
  }
}

// Root

TEST(Root, RoundTripsEveryField) {
  const RootData data = sample_root();
  const Bytes sealed = seal_root(keys(), data);
  const RootData opened = open_root(keys(), sealed);
  EXPECT_EQ(opened.vault_id, data.vault_id);
  EXPECT_EQ(opened.generation, data.generation);
  EXPECT_EQ(opened.created, data.created);
  EXPECT_EQ(opened.chunk_params, data.chunk_params);
  EXPECT_EQ(opened.next_seq, data.next_seq);
  EXPECT_EQ(opened.segments, data.segments);
  expect_same_delta(opened.tail, data.tail);
}

TEST(Root, RoundTripsAnEmptyCatalog) {
  RootData data;
  data.vault_id = vault_id(1);
  data.chunk_params = ChunkParams::defaults();
  const RootData opened = open_root(keys(), seal_root(keys(), data));
  EXPECT_EQ(opened.vault_id, data.vault_id);
  EXPECT_EQ(opened.chunk_params, data.chunk_params);
  EXPECT_TRUE(opened.segments.empty());
  EXPECT_TRUE(opened.tail.empty());
}

TEST(Root, HeaderHoldsTheSaltAndCost) {
  const VaultKeys other = test_keys("test passphrase", 9);
  const RootHeader header = read_root_header(seal_root(other, sample_root()));
  EXPECT_EQ(header.salt, other.salt());
  EXPECT_EQ(header.log_n, other.log_n());
  EXPECT_EQ(header.log_n, VaultKeys::kMinLogN);
}

TEST(Root, HeaderRejectsAnotherDocument) {
  const Bytes segment = seal_segment(keys(), vault_id(1), 0, text_bytes("a catalog fragment"));
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(segment); }), kNotARoot);
  Bytes pack(kPackHeader.begin(), kPackHeader.end());
  pack.resize(200, 0x33);
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(pack); }), kNotARoot);
}

TEST(Root, HeaderRejectsAnotherFormatVersion) {
  Bytes root = seal_root(keys(), sample_root());
  root[4] = kFormatVersion + 1;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(root); }), kNotARoot);
}

TEST(Root, HeaderNamesAnOlderFormatVersion) {
  Bytes root = seal_root(keys(), sample_root());
  root[4] = kFormatVersion - 1;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(root); }),
            "the pinned root is of tgvault format 2, which this version cannot read; get the files with "
            "tgvault 2.x and put them into a new vault (see the README)");
}

TEST(Root, HeaderRejectsATruncatedDocument) {
  const Bytes root = seal_root(keys(), sample_root());
  for (const std::size_t size :
       {std::size_t{0}, std::size_t{4}, kRootHeaderSize, kRootHeaderSize + kSealOverhead - 1}) {
    const ByteView truncated = ByteView(root).first(size);
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(truncated); }), kNotARoot) << "size " << size;
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_root(keys(), truncated); }), kNotARoot) << "size " << size;
  }
}

TEST(Root, HeaderRejectsAnOutOfRangeCost) {
  Bytes root = seal_root(keys(), sample_root());
  for (const int log_n : {VaultKeys::kMinLogN - 1, VaultKeys::kMaxLogN + 1, 20, 255}) {
    root[5] = static_cast<std::uint8_t>(log_n);
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)read_root_header(root); }),
              "the vault root has an invalid scrypt cost")
        << log_n;
  }
}

TEST(Root, HeaderAcceptsTheDefaultCostAsTheHighest) {
  Bytes root = seal_root(keys(), sample_root());
  root[5] = VaultKeys::kDefaultLogN;
  EXPECT_EQ(read_root_header(root).log_n, 17);
}

TEST(Root, WrongPassphraseCannotDecrypt) {
  const Bytes root = seal_root(keys(), sample_root());
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_root(test_keys("wrong passphrase"), root); }), kWrongPassphrase);
}

TEST(Root, RootOfAnotherKeyIsRejected) {
  const Bytes root = seal_root(test_keys("test passphrase", 9), sample_root());
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_root(keys(), root); }),
            "the vault root was sealed with a different key; was the vault re-created?");
}

TEST(Root, FlippedBitInTheSealedBodyCannotDecrypt) {
  const Bytes root = seal_root(keys(), sample_root());
  for (const std::size_t at : {kRootHeaderSize, root.size() / 2, root.size() - 1}) {
    Bytes damaged = root;
    damaged[at] ^= 0x80U;
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_root(keys(), damaged); }), kWrongPassphrase) << "byte " << at;
  }
}

TEST(Root, FlippedBitInTheSaltIsRejected) {
  Bytes root = seal_root(keys(), sample_root());
  root[kRootHeaderSize - 1] ^= 0x01U;
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_root(keys(), root); }),
            "the vault root was sealed with a different key; was the vault re-created?");
}

TEST(Root, TwoSealsOfTheSameDataDiffer) {
  const RootData data = sample_root();
  EXPECT_NE(seal_root(keys(), data), seal_root(keys(), data));
}

// Segments

TEST(Segment, RoundTripsAFragment) {
  const Bytes fragment = text_bytes("a short catalog fragment");
  const Bytes sealed = seal_segment(keys(), vault_id(1), 7, fragment);
  EXPECT_EQ(open_segment(keys(), vault_id(1), 7, sealed), fragment);
}

TEST(Segment, RoundTripsCompressibleAndRandomFragments) {
  for (const Bytes& fragment : {repetitive_bytes(100'000), random_bytes(10'000, 3), Bytes{}}) {
    const Bytes sealed = seal_segment(keys(), vault_id(1), 0, fragment);
    EXPECT_EQ(open_segment(keys(), vault_id(1), 0, sealed), fragment);
  }
  EXPECT_LT(seal_segment(keys(), vault_id(1), 0, repetitive_bytes(100'000)).size(), 10'000U);
}

TEST(Segment, AnotherSequenceNumberFailsAuthentication) {
  const Bytes sealed = seal_segment(keys(), vault_id(1), 7, text_bytes("fragment"));
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_segment(keys(), vault_id(1), 8, sealed); }),
            segment_auth_error(8));
}

TEST(Segment, AnotherVaultIdFailsAuthentication) {
  const Bytes sealed = seal_segment(keys(), vault_id(1), 7, text_bytes("fragment"));
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_segment(keys(), vault_id(2), 7, sealed); }),
            segment_auth_error(7));
}

TEST(Segment, AnotherKeyFailsAuthentication) {
  const Bytes sealed = seal_segment(test_keys("another passphrase"), vault_id(1), 7, text_bytes("fragment"));
  EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_segment(keys(), vault_id(1), 7, sealed); }),
            segment_auth_error(7));
}

TEST(Segment, FlippedBitFailsAuthentication) {
  const Bytes sealed = seal_segment(keys(), vault_id(1), 7, text_bytes("fragment"));
  for (const std::size_t at : {std::size_t{0}, std::size_t{4}, std::size_t{10}, sealed.size() - 1}) {
    Bytes damaged = sealed;
    damaged[at] ^= 0x04U;
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_segment(keys(), vault_id(1), 7, damaged); }),
              segment_auth_error(7))
        << "byte " << at;
  }
}

TEST(Segment, TruncatedSegmentFailsAuthentication) {
  const Bytes sealed = seal_segment(keys(), vault_id(1), 7, text_bytes("fragment"));
  for (const std::size_t size : {std::size_t{0}, std::size_t{3}, std::size_t{5}, sealed.size() - 1}) {
    const ByteView truncated = ByteView(sealed).first(size);
    EXPECT_EQ(error_of<IntegrityError>([&] { (void)open_segment(keys(), vault_id(1), 7, truncated); }),
              segment_auth_error(7))
        << "size " << size;
  }
}

// Catalog stream

TEST(Stream, ApplyReproducesTheStateTheDeltasDescribe) {
  const Delta first = first_delta();
  const Delta second = second_delta();
  State expected;
  expected.apply(first);
  expected.apply(second);

  State state;
  apply_stream(state, write_stream({&first, &second}));
  EXPECT_EQ(state.packs(), expected.packs());
  EXPECT_EQ(state.files(), expected.files());
  EXPECT_EQ(state.chunk_count(), expected.chunk_count());
  EXPECT_EQ(state.chunk_count(), 4U);
  EXPECT_EQ(locations_of(state), locations_of(expected));
  ASSERT_NE(state.file("docs/a.txt"), nullptr);
  EXPECT_EQ(state.file("docs/a.txt")->chunks, std::vector<ChunkId>{fake_id(4)});
  EXPECT_EQ(state.file("b.bin"), nullptr);
}

TEST(Stream, StreamIsTheConcatenationOfTheDeltas) {
  const Delta first = first_delta();
  const Delta second = second_delta();
  Writer writer;
  first.write(writer);
  second.write(writer);
  EXPECT_EQ(write_stream({&first, &second}), writer.data());
}

TEST(Stream, EmptyStreamLeavesTheStateEmpty) {
  State state;
  apply_stream(state, write_stream({}));
  EXPECT_TRUE(state.packs().empty());
  EXPECT_TRUE(state.files().empty());
  EXPECT_EQ(state.chunk_count(), 0U);
}

TEST(Stream, OutOfOrderDeltasAreRejected) {
  const Delta first = first_delta();
  const Delta second = second_delta();
  State state;
  EXPECT_EQ(error_of<IntegrityError>([&] { apply_stream(state, write_stream({&second, &first})); }),
            "the catalog is inconsistent: its pack numbering has a gap");
}

TEST(Stream, TruncatedStreamIsMalformed) {
  const Delta first = first_delta();
  const Bytes stream = write_stream({&first});
  State state;
  const std::string error =
      error_of<IntegrityError>([&] { apply_stream(state, ByteView(stream).first(stream.size() - 1)); });
  EXPECT_TRUE(error.starts_with("the catalog is malformed: ")) << error;
}

}  // namespace
}  // namespace tgvault
