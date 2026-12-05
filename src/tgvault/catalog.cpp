#include <limits>
#include <optional>
#include <string>
#include <string_view>

#include <tgvault/catalog.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::size_t kMaxNameBytes = 4096;
constexpr std::uint8_t kRemoveFile = 0;
constexpr std::uint8_t kUpsertFile = 1;
constexpr std::uint8_t kKnownBlobFlags = kBlobCompressed;
constexpr std::uint32_t kPermissionBits = 07777;
// Smallest encodings, used to bound element counts read from untrusted data.
constexpr std::size_t kMinPackBytes = 4;
constexpr std::size_t kMinBlobBytes = kChunkIdSize + 5;
constexpr std::size_t kMinFileBytes = 2;

void write_blob(Writer& out, const ChunkId& id, const BlobLoc& loc) {
  out.raw(id);
  out.uvarint(loc.pack);
  out.uvarint(loc.offset);
  out.uvarint(loc.stored_size);
  out.uvarint(loc.raw_size);
  out.u8(loc.flags);
}

void write_file(Writer& out, const std::string& name, const std::optional<FileEntry>& entry) {
  out.str(name);
  if (!entry) {
    out.u8(kRemoveFile);
    return;
  }
  out.u8(kUpsertFile);
  out.uvarint(entry->size);
  out.svarint(entry->mtime_ns);
  out.uvarint(entry->mode);
  out.svarint(entry->added);
  out.uvarint(entry->chunks.size());
  for (const ChunkId& id : entry->chunks) {
    out.raw(id);
  }
}

std::optional<FileEntry> read_file(Reader& in, std::string name) {
  const std::uint8_t op = in.u8();
  if (op == kRemoveFile) {
    return std::nullopt;
  }
  if (op != kUpsertFile) {
    in.fail("a file record has an unknown kind");
  }
  FileEntry entry;
  entry.name = std::move(name);
  entry.size = in.uvarint();
  entry.mtime_ns = in.svarint();
  entry.mode = in.uvarint32() & kPermissionBits;
  entry.added = in.svarint();
  entry.chunks.resize(in.count(kChunkIdSize));
  for (ChunkId& id : entry.chunks) {
    id = in.array<kChunkIdSize>();
  }
  return entry;
}

bool is_bad_name_byte(char c) noexcept {
  const auto byte = static_cast<unsigned char>(c);
  return byte < 0x20 || byte == 0x7f;
}

}  // namespace

bool Delta::empty() const noexcept {
  return packs.empty() && blobs.empty() && files.empty();
}

void Delta::merge(Delta later) {
  if (later.first_pack != first_pack + packs.size()) {
    throw IntegrityError("catalog changes are out of order");
  }
  packs.insert(packs.end(), std::make_move_iterator(later.packs.begin()), std::make_move_iterator(later.packs.end()));
  blobs.insert(blobs.end(), later.blobs.begin(), later.blobs.end());
  for (auto& [name, entry] : later.files) {
    files.insert_or_assign(name, std::move(entry));
  }
}

void Delta::rebase(std::uint32_t new_first_pack) {
  for (auto& [id, loc] : blobs) {
    if (loc.pack >= first_pack) {
      loc.pack = loc.pack - first_pack + new_first_pack;
    }
  }
  first_pack = new_first_pack;
}

void Delta::write(Writer& out) const {
  out.uvarint(first_pack);
  out.uvarint(packs.size());
  for (const PackRef& pack : packs) {
    out.svarint(pack.message_id);
    out.str(pack.file_id);
    out.uvarint(pack.size);
    out.svarint(pack.created);
  }
  out.uvarint(blobs.size());
  for (const auto& [id, loc] : blobs) {
    write_blob(out, id, loc);
  }
  out.uvarint(files.size());
  for (const auto& [name, entry] : files) {
    write_file(out, name, entry);
  }
}

Delta Delta::read(Reader& in) {
  Delta delta;
  delta.first_pack = in.uvarint32();
  delta.packs.resize(in.count(kMinPackBytes));
  for (PackRef& pack : delta.packs) {
    pack.message_id = in.svarint();
    pack.file_id = in.str();
    pack.size = in.uvarint();
    pack.created = in.svarint();
  }
  delta.blobs.resize(in.count(kMinBlobBytes));
  for (auto& [id, loc] : delta.blobs) {
    id = in.array<kChunkIdSize>();
    loc.pack = in.uvarint32();
    loc.offset = in.uvarint();
    loc.stored_size = in.uvarint32();
    loc.raw_size = in.uvarint32();
    loc.flags = in.u8();
    if ((loc.flags & ~kKnownBlobFlags) != 0) {
      in.fail("a blob has unknown flags");
    }
  }
  const std::size_t file_count = in.count(kMinFileBytes);
  for (std::size_t i = 0; i < file_count; ++i) {
    std::string name = in.str();
    std::optional<FileEntry> entry = read_file(in, name);
    if (!delta.files.emplace(std::move(name), std::move(entry)).second) {
      in.fail("a file is listed twice");
    }
  }
  return delta;
}

void State::check(const Delta& delta) const {
  if (delta.first_pack != packs_.size() ||
      delta.packs.size() > std::numeric_limits<std::uint32_t>::max() - packs_.size()) {
    throw IntegrityError("the catalog is inconsistent: its pack numbering has a gap");
  }
  const auto pack_size = [&](std::uint32_t pack) -> std::optional<std::uint64_t> {
    if (pack < packs_.size()) {
      return packs_[pack].size;
    }
    if (pack - packs_.size() < delta.packs.size()) {
      return delta.packs[pack - packs_.size()].size;
    }
    return std::nullopt;
  };
  std::unordered_map<ChunkId, std::uint32_t, ChunkIdHash> added;
  added.reserve(delta.blobs.size());
  for (const auto& [id, loc] : delta.blobs) {
    const std::optional<std::uint64_t> size = pack_size(loc.pack);
    if (!size || loc.offset > *size || loc.stored_size > *size - loc.offset) {
      throw IntegrityError("the catalog is inconsistent: a blob lies outside its pack");
    }
    added.try_emplace(id, loc.raw_size);
  }
  for (const auto& [name, entry] : delta.files) {
    if (!entry) {
      continue;
    }
    std::uint64_t total = 0;
    for (const ChunkId& id : entry->chunks) {
      if (const BlobLoc* loc = find(id)) {
        total += loc->raw_size;
      } else if (const auto it = added.find(id); it != added.end()) {
        total += it->second;
      } else {
        throw IntegrityError("the catalog is inconsistent: '" + name + "' uses a chunk that is not stored");
      }
    }
    if (total != entry->size) {
      throw IntegrityError("the catalog is inconsistent: the chunks of '" + name + "' do not add up to its size");
    }
  }
}

void State::check_names(const Delta& delta) const {
  // Whether `name` is a file once the delta is applied.
  const auto is_file = [&](std::string_view name) {
    const auto change = delta.files.find(name);
    return change != delta.files.end() ? change->second.has_value() : files_.contains(name);
  };
  // A file under `dir` (ending in '/') once the delta is applied.
  const auto file_under = [&](std::string_view dir) -> std::optional<std::string_view> {
    for (auto it = delta.files.lower_bound(dir); it != delta.files.end() && it->first.starts_with(dir); ++it) {
      if (it->second) {
        return it->first;
      }
    }
    for (auto it = files_.lower_bound(dir); it != files_.end() && it->first.starts_with(dir); ++it) {
      if (const auto change = delta.files.find(it->first); change == delta.files.end() || change->second) {
        return it->first;
      }
    }
    return std::nullopt;
  };
  const auto conflict = [](std::string_view name, std::string_view other, std::string_view both) {
    return VaultError("'" + std::string(name) + "' and '" + std::string(other) + "' cannot both be stored: '" +
                      std::string(both) + "' would be a file and a directory");
  };
  for (const auto& [name, entry] : delta.files) {
    if (!entry) {
      continue;
    }
    for (std::size_t slash = name.find('/'); slash != std::string::npos; slash = name.find('/', slash + 1)) {
      if (const std::string_view parent = std::string_view(name).substr(0, slash); is_file(parent)) {
        throw conflict(name, parent, parent);
      }
    }
    if (const std::optional<std::string_view> under = file_under(name + "/")) {
      throw conflict(name, *under, name);
    }
  }
}

void State::apply(const Delta& delta) {
  check(delta);
  packs_.insert(packs_.end(), delta.packs.begin(), delta.packs.end());
  for (const auto& [id, loc] : delta.blobs) {
    chunks_.try_emplace(id, loc);
  }
  for (const auto& [name, entry] : delta.files) {
    if (entry) {
      files_.insert_or_assign(name, *entry);
    } else {
      files_.erase(name);
    }
  }
}

const BlobLoc* State::find(const ChunkId& id) const {
  const auto it = chunks_.find(id);
  return it == chunks_.end() ? nullptr : &it->second;
}

const FileEntry* State::file(std::string_view name) const {
  const auto it = files_.find(name);
  return it == files_.end() ? nullptr : &it->second;
}

std::vector<const FileEntry*> State::files_under(std::string_view prefix) const {
  std::vector<const FileEntry*> out;
  for (auto it = files_.lower_bound(prefix); it != files_.end() && it->first.starts_with(prefix); ++it) {
    out.push_back(&it->second);
  }
  return out;
}

void State::write_snapshot(Writer& out) const {
  out.uvarint(0);
  out.uvarint(packs_.size());
  for (const PackRef& pack : packs_) {
    out.svarint(pack.message_id);
    out.str(pack.file_id);
    out.uvarint(pack.size);
    out.svarint(pack.created);
  }
  out.uvarint(chunks_.size());
  for (const auto& [id, loc] : chunks_) {
    write_blob(out, id, loc);
  }
  out.uvarint(files_.size());
  for (const auto& [name, entry] : files_) {
    write_file(out, name, entry);
  }
}

CatalogStats State::stats() const {
  CatalogStats stats;
  stats.files = files_.size();
  for (const auto& [name, entry] : files_) {
    stats.file_bytes += entry.size;
  }
  stats.packs = packs_.size();
  for (const PackRef& pack : packs_) {
    stats.stored_bytes += pack.size;
  }
  return stats;
}

void validate_name(std::string_view name) {
  const std::string shown(name.substr(0, 200));
  if (name.empty()) {
    throw VaultError("a name in the vault must not be empty");
  }
  if (name.size() > kMaxNameBytes) {
    throw VaultError("'" + shown + "...' is longer than 4096 bytes");
  }
  for (const char c : name) {
    if (is_bad_name_byte(c)) {
      throw VaultError("'" + shown + "' contains a control character");
    }
  }
  std::string_view rest = name;
  while (true) {
    const std::size_t slash = rest.find('/');
    const std::string_view part = rest.substr(0, slash);
    if (part.empty() || part == "." || part == "..") {
      throw VaultError("'" + shown + "' is not a valid name: use a relative path without empty, '.' or '..' parts");
    }
    if (slash == std::string_view::npos) {
      return;
    }
    rest.remove_prefix(slash + 1);
  }
}

}  // namespace tgvault
