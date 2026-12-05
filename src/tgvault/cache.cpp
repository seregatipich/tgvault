#include <algorithm>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <memory>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <vector>

#include <tgvault/cache.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::string_view kEntrySuffix = ".bin";
constexpr std::string_view kMarkSuffix = ".mark";
constexpr std::string_view kLockName = "lock";
constexpr std::size_t kMaxIdLength = 128;
constexpr mode_t kPrivateDir = 0700;
constexpr mode_t kPrivateFile = 0600;

bool is_safe_id(std::string_view id) {
  return !id.empty() && id.size() <= kMaxIdLength && std::ranges::all_of(id, [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  });
}

/// The contents of the regular file at `path`, or nothing when it cannot be read.
std::optional<Bytes> read_whole(const std::filesystem::path& path) {
  const UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));  // NOLINT(*-vararg)
  struct stat info {};
  if (!fd.valid() || ::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode)) {
    return std::nullopt;
  }
  Bytes data(static_cast<std::size_t>(info.st_size));
  try {
    if (!read_exact_at(fd.get(), data, 0, path.string())) {
      return std::nullopt;
    }
  } catch (const VaultError&) {
    return std::nullopt;
  }
  return data;
}

/// A mark as store_mark() writes it, "<generation> <file_unique_id>\n"; nothing for anything else.
std::optional<RootMark> parse_mark(std::string_view text) {
  const std::size_t space = text.find(' ');
  if (space == std::string_view::npos || space == 0 || !text.ends_with('\n')) {
    return std::nullopt;
  }
  const std::string_view digits = text.substr(0, space);
  RootMark mark;
  const auto [end, error] =
      std::from_chars(std::to_address(digits.begin()), std::to_address(digits.end()), mark.generation);
  mark.file_unique_id = text.substr(space + 1, text.size() - space - 2);
  if (error != std::errc{} || end != std::to_address(digits.end()) || !is_safe_id(mark.file_unique_id)) {
    return std::nullopt;
  }
  return mark;
}

}  // namespace

std::optional<std::filesystem::path> CatalogCache::path_of(std::string_view id, std::string_view suffix) const {
  if (dir_.empty() || !is_safe_id(id)) {
    return std::nullopt;
  }
  return dir_ / (std::string(id) + std::string(suffix));
}

bool CatalogCache::ensure_dir() const noexcept {
  std::error_code error;
  std::filesystem::create_directories(dir_, error);
  return !error && ::chmod(dir_.c_str(), kPrivateDir) == 0;
}

void CatalogCache::write_atomically(const std::filesystem::path& path, ByteView data) const noexcept {
  if (!ensure_dir()) {
    return;
  }
  try {
    const std::string pattern = path.string() + ".XXXXXX";
    std::vector<char> temp(pattern.begin(), pattern.end());
    temp.push_back('\0');
    const UniqueFd fd(::mkostemp(temp.data(), O_CLOEXEC));
    if (!fd.valid()) {
      return;
    }
    try {
      write_all_at(fd.get(), data, 0, temp.data());
      if (::rename(temp.data(), path.c_str()) == 0) {
        return;
      }
    } catch (const VaultError&) {  // NOLINT(bugprone-empty-catch): fall through to the cleanup
    }
    ::unlink(temp.data());
  } catch (...) {  // NOLINT(bugprone-empty-catch): a cache write failure only costs speed
  }
}

std::optional<Bytes> CatalogCache::load(std::string_view file_unique_id) const {
  const std::optional<std::filesystem::path> path = path_of(file_unique_id, kEntrySuffix);
  return path ? read_whole(*path) : std::nullopt;
}

void CatalogCache::store(std::string_view file_unique_id, ByteView data) const noexcept {
  try {
    if (const std::optional<std::filesystem::path> path = path_of(file_unique_id, kEntrySuffix)) {
      write_atomically(*path, data);
    }
  } catch (...) {  // NOLINT(bugprone-empty-catch): a cache write failure only costs speed
  }
}

void CatalogCache::retain(const std::vector<std::string>& keep) const noexcept {
  try {
    std::error_code error;
    for (std::filesystem::directory_iterator it(dir_, error), end; !error && it != end; it.increment(error)) {
      const std::string file = it->path().filename().string();
      if (file == kLockName || file.ends_with(kMarkSuffix)) {
        continue;
      }
      const bool kept = file.ends_with(kEntrySuffix) &&
                        std::ranges::find(keep, file.substr(0, file.size() - kEntrySuffix.size())) != keep.end();
      if (!kept) {
        std::error_code ignored;
        std::filesystem::remove(it->path(), ignored);
      }
    }
  } catch (...) {  // NOLINT(bugprone-empty-catch): pruning the cache is best effort
  }
}

std::optional<RootMark> CatalogCache::load_mark(std::string_view vault_id) const {
  const std::optional<std::filesystem::path> path = path_of(vault_id, kMarkSuffix);
  const std::optional<Bytes> data = path ? read_whole(*path) : std::nullopt;
  return data ? parse_mark(as_chars(*data)) : std::nullopt;
}

void CatalogCache::store_mark(std::string_view vault_id, const RootMark& mark) const noexcept {
  try {
    const std::optional<std::filesystem::path> path = path_of(vault_id, kMarkSuffix);
    if (!path || !is_safe_id(mark.file_unique_id)) {
      return;
    }
    if (const std::optional<RootMark> recorded = load_mark(vault_id);
        recorded && recorded->generation > mark.generation) {
      return;
    }
    const std::string text = std::to_string(mark.generation) + " " + mark.file_unique_id + "\n";
    write_atomically(*path, as_bytes(text));
  } catch (...) {  // NOLINT(bugprone-empty-catch): a lost mark only weakens the rollback check
  }
}

UniqueFd CatalogCache::lock_writer() const {
  if (!ensure_dir()) {
    throw VaultError("cannot create the cache directory " + dir_.string() + " (set TGVAULT_CACHE_DIR)");
  }
  const std::filesystem::path path = dir_ / kLockName;
  UniqueFd fd(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, kPrivateFile));  // NOLINT(*-vararg)
  if (!fd.valid()) {
    throw VaultError(errno_message("cannot open " + path.string()));
  }
  if (::flock(fd.get(), LOCK_EX | LOCK_NB) != 0) {
    if (errno == EWOULDBLOCK) {
      throw VaultError("another tgvault process is changing this vault right now (lock: " + path.string() + ")");
    }
    throw VaultError(errno_message("cannot lock " + path.string()));
  }
  return fd;
}

}  // namespace tgvault
