#include <algorithm>
#include <string>

#include <tgvault/compress.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/formats.hpp>

namespace tgvault {

namespace {

constexpr std::array<std::uint8_t, 5> kBlobAadMagic{'T', 'G', 'V', 'B', kFormatVersion};
constexpr std::array<std::uint8_t, 5> kSegmentMagic{'T', 'G', 'V', 'I', kFormatVersion};
constexpr std::array<std::uint8_t, 5> kRootMagic{'T', 'G', 'V', 'R', kFormatVersion};
constexpr std::size_t kRootHeaderSize = kRootMagic.size() + 1 + kSaltSize;
constexpr int kCatalogZstdLevel = 3;
constexpr std::uint8_t kPayloadRaw = 0;
constexpr std::uint8_t kPayloadZstd = 1;
/// Decompressed size accepted from a payload, so damaged data cannot ask for huge buffers.
constexpr std::uint64_t kMaxPayloadSize = std::uint64_t{256} << 20U;

Bytes blob_aad(const ChunkId& id, std::uint32_t raw_size, std::uint8_t flags) {
  Writer aad;
  aad.raw(kBlobAadMagic);
  aad.u8(flags);
  aad.u32(raw_size);
  aad.raw(id);
  return std::move(aad).take();
}

Bytes segment_aad(const VaultId& vault, std::uint64_t seq) {
  Writer aad;
  aad.raw(kSegmentMagic);
  aad.raw(vault);
  aad.u64(seq);
  return std::move(aad).take();
}

Bytes encode_payload(ByteView data) {
  Bytes compressed;
  Writer out;
  if (compress(data, kCatalogZstdLevel, compressed)) {
    out.u8(kPayloadZstd);
    out.uvarint(data.size());
    out.raw(compressed);
  } else {
    out.u8(kPayloadRaw);
    out.raw(data);
  }
  return std::move(out).take();
}

Bytes decode_payload(ByteView payload, std::string_view what) {
  Reader in(payload, what);
  const std::uint8_t kind = in.u8();
  if (kind == kPayloadRaw) {
    const ByteView rest = in.raw(in.remaining());
    return {rest.begin(), rest.end()};
  }
  if (kind != kPayloadZstd) {
    in.fail("its payload has an unknown encoding");
  }
  const std::uint64_t size = in.uvarint();
  if (size > kMaxPayloadSize) {
    in.fail("its payload is too large");
  }
  Bytes out;
  decompress(in.raw(in.remaining()), static_cast<std::size_t>(size), out);
  return out;
}

void write_root_body(Writer& out, const RootData& data) {
  out.raw(data.vault_id);
  out.uvarint(data.generation);
  out.svarint(data.created);
  out.uvarint(data.chunk_params.min_size);
  out.uvarint(data.chunk_params.avg_size);
  out.uvarint(data.chunk_params.max_size);
  out.uvarint(data.next_seq);
  out.uvarint(data.segments.size());
  for (const SegmentRef& segment : data.segments) {
    out.uvarint(segment.seq);
    out.svarint(segment.message_id);
    out.str(segment.file_id);
    out.str(segment.file_unique_id);
    out.uvarint(segment.size);
  }
  data.tail.write(out);
}

RootData read_root_body(Reader& in) {
  RootData data;
  data.vault_id = in.array<kVaultIdSize>();
  data.generation = in.uvarint();
  data.created = in.svarint();
  data.chunk_params.min_size = in.uvarint32();
  data.chunk_params.avg_size = in.uvarint32();
  data.chunk_params.max_size = in.uvarint32();
  data.chunk_params.validate();
  data.next_seq = in.uvarint();
  data.segments.resize(in.count(4));
  for (SegmentRef& segment : data.segments) {
    segment.seq = in.uvarint();
    segment.message_id = in.svarint();
    segment.file_id = in.str();
    segment.file_unique_id = in.str();
    segment.size = in.uvarint();
    if (segment.seq >= data.next_seq) {
      in.fail("a segment has a sequence number from the future");
    }
  }
  data.tail = Delta::read(in);
  in.expect_end();
  return data;
}

}  // namespace

SealedBlob seal_blob(const VaultKeys& keys, const ChunkId& id, ByteView chunk, int zstd_level) {
  SealedBlob blob;
  blob.id = id;
  blob.raw_size = static_cast<std::uint32_t>(chunk.size());
  Bytes compressed;
  const bool use_zstd = zstd_level > 0 && compress(chunk, zstd_level, compressed);
  blob.flags = use_zstd ? kBlobCompressed : std::uint8_t{0};
  const Bytes aad = blob_aad(id, blob.raw_size, blob.flags);
  blob.data.reserve((use_zstd ? compressed.size() : chunk.size()) + kSealOverhead);
  keys.seal(use_zstd ? ByteView(compressed) : chunk, aad, blob.data);
  return blob;
}

Bytes open_blob(const VaultKeys& keys, const ChunkId& id, const BlobLoc& loc, ByteView sealed) {
  const std::string what = "chunk " + to_hex(ByteView(id).first(8));
  Bytes plaintext;
  if (sealed.size() != loc.stored_size || !keys.open(sealed, blob_aad(id, loc.raw_size, loc.flags), plaintext)) {
    throw IntegrityError(what + " failed authentication (the pack is damaged or was tampered with)");
  }
  if ((loc.flags & kBlobCompressed) != 0) {
    Bytes raw;
    decompress(plaintext, loc.raw_size, raw);
    plaintext = std::move(raw);
  }
  if (plaintext.size() != loc.raw_size || keys.chunk_id(plaintext) != id) {
    throw IntegrityError(what + " does not match its id");
  }
  return plaintext;
}

RootHeader read_root_header(ByteView root) {
  if (root.size() > kRootMagic.size() && std::equal(kRootMagic.begin(), kRootMagic.end() - 1, root.begin()) &&
      root[kRootMagic.size() - 1] < kFormatVersion) {
    throw IntegrityError("the pinned root is of tgvault format " + std::to_string(root[kRootMagic.size() - 1]) +
                         ", which this version cannot read; get the files with tgvault 2.x and put them into a "
                         "new vault (see the README)");
  }
  if (root.size() < kRootHeaderSize + kSealOverhead ||
      !std::equal(kRootMagic.begin(), kRootMagic.end(), root.begin())) {
    throw IntegrityError("the pinned document is not a tgvault root of this version");
  }
  Reader in(root.subspan(kRootMagic.size()), "the vault root");
  RootHeader header;
  header.log_n = in.u8();
  header.salt = in.array<kSaltSize>();
  if (header.log_n < VaultKeys::kMinLogN || header.log_n > VaultKeys::kMaxLogN) {
    throw IntegrityError("the vault root has an invalid scrypt cost");
  }
  return header;
}

Bytes seal_root(const VaultKeys& keys, const RootData& data) {
  Writer body;
  write_root_body(body, data);
  Writer out;
  out.raw(kRootMagic);
  out.u8(keys.log_n());
  out.raw(keys.salt());
  Bytes root = std::move(out).take();
  const Bytes header(root.begin(), root.end());
  keys.seal(encode_payload(body.data()), header, root);
  return root;
}

RootData open_root(const VaultKeys& keys, ByteView root) {
  const RootHeader header = read_root_header(root);
  if (header.salt != keys.salt() || header.log_n != keys.log_n()) {
    throw IntegrityError("the vault root was sealed with a different key; was the vault re-created?");
  }
  Bytes payload;
  if (!keys.open(root.subspan(kRootHeaderSize), root.first(kRootHeaderSize), payload)) {
    throw IntegrityError("cannot decrypt the vault root: wrong passphrase or damaged data");
  }
  const Bytes body = decode_payload(payload, "the vault root");
  Reader in(body, "the vault root");
  return read_root_body(in);
}

Bytes seal_segment(const VaultKeys& keys, const VaultId& vault, std::uint64_t seq, ByteView fragment) {
  Bytes out(kSegmentMagic.begin(), kSegmentMagic.end());
  keys.seal(encode_payload(fragment), segment_aad(vault, seq), out);
  return out;
}

Bytes open_segment(const VaultKeys& keys, const VaultId& vault, std::uint64_t seq, ByteView segment) {
  Bytes payload;
  if (segment.size() < kSegmentMagic.size() ||
      !std::equal(kSegmentMagic.begin(), kSegmentMagic.end(), segment.begin()) ||
      !keys.open(segment.subspan(kSegmentMagic.size()), segment_aad(vault, seq), payload)) {
    throw IntegrityError("catalog segment " + std::to_string(seq) +
                         " failed authentication (damaged, tampered or from another vault)");
  }
  return decode_payload(payload, "a catalog segment");
}

Bytes write_stream(const std::vector<const Delta*>& deltas) {
  Writer out;
  for (const Delta* delta : deltas) {
    delta->write(out);
  }
  return std::move(out).take();
}

void apply_stream(State& state, ByteView stream) {
  Reader in(stream, "the catalog");
  while (in.remaining() != 0) {
    state.apply(Delta::read(in));
  }
}

}  // namespace tgvault
