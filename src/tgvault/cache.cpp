#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <vector>

#include <tgvault/cache.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::string_view kEntrySuffix = ".bin";
constexpr std::string_view kLockName = "lock";
constexpr std::size_t kMaxIdLength = 128;
constexpr mode_t kPrivateDir = 0700;
constexpr mode_t kPrivateFile = 0600;

bool is_safe_id(std::string_view id) {
  return !id.empty() && id.size() <= kMaxIdLength && std::ranges::all_of(id, [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  });
}

}  // namespace

std::optional<std::filesystem::path> CatalogCache::entry(std::string_view file_unique_id) const {
  if (dir_.empty() || !is_safe_id(file_unique_id)) {
    return std::nullopt;
  }
  return dir_ / (std::string(file_unique_id) + std::string(kEntrySuffix));
}

bool CatalogCache::ensure_dir() const noexcept {
  std::error_code error;
  std::filesystem::create_directories(dir_, error);
  return !error && ::chmod(dir_.c_str(), kPrivateDir) == 0;
}

std::optional<Bytes> CatalogCache::load(std::string_view file_unique_id) const {
  const std::optional<std::filesystem::path> path = entry(file_unique_id);
  if (!path) {
    return std::nullopt;
  }
  const UniqueFd fd(::open(path->c_str(), O_RDONLY | O_CLOEXEC));  // NOLINT(*-vararg)
  struct stat info {};
  if (!fd.valid() || ::fstat(fd.get(), &info) != 0 || !S_ISREG(info.st_mode)) {
    return std::nullopt;
  }
  Bytes data(static_cast<std::size_t>(info.st_size));
  try {
    if (!read_exact_at(fd.get(), data, 0, path->string())) {
      return std::nullopt;
    }
  } catch (const VaultError&) {
    return std::nullopt;
  }
  return data;
}

void CatalogCache::store(std::string_view file_unique_id, ByteView data) const noexcept {
  const std::optional<std::filesystem::path> path = entry(file_unique_id);
  if (!path || !ensure_dir()) {
    return;
  }
  try {
    const std::string pattern = path->string() + ".XXXXXX";
    std::vector<char> temp(pattern.begin(), pattern.end());
    temp.push_back('\0');
    const UniqueFd fd(::mkostemp(temp.data(), O_CLOEXEC));
    if (!fd.valid()) {
      return;
    }
    try {
      write_all_at(fd.get(), data, 0, temp.data());
      if (::rename(temp.data(), path->c_str()) == 0) {
        return;
      }
    } catch (const VaultError&) {  // NOLINT(bugprone-empty-catch): fall through to the cleanup
    }
    ::unlink(temp.data());
  } catch (...) {  // NOLINT(bugprone-empty-catch): a cache write failure only costs speed
  }
}

void CatalogCache::retain(const std::vector<std::string>& keep) const noexcept {
  try {
    std::error_code error;
    for (std::filesystem::directory_iterator it(dir_, error), end; !error && it != end; it.increment(error)) {
      const std::string file = it->path().filename().string();
      if (file == kLockName) {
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
