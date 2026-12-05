#include <array>
#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <fcntl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

#include <tgvault/errors.hpp>
#include <tgvault/files.hpp>

namespace tgvault {

namespace {

constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
constexpr std::uint32_t kRestoredModeBits = 0777;

timespec to_timespec(std::int64_t ns) {
  std::int64_t seconds = ns / kNanosPerSecond;
  std::int64_t rest = ns % kNanosPerSecond;
  if (rest < 0) {
    rest += kNanosPerSecond;
    --seconds;
  }
  return {static_cast<time_t>(seconds), static_cast<long>(rest)};
}

/// Makes a rename or link in `dir` durable; best effort, as some filesystems refuse it.
void sync_directory(const std::filesystem::path& dir) noexcept {
  const UniqueFd fd(::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));  // NOLINT(*-vararg)
  if (fd.valid()) {
    ::fsync(fd.get());
  }
}

std::filesystem::path parent_of(const std::filesystem::path& path) {
  const std::filesystem::path parent = path.parent_path();
  return parent.empty() ? std::filesystem::path(".") : parent;
}

}  // namespace

void check_destination(const std::filesystem::path& path, bool overwrite) {
  std::error_code error;
  const std::filesystem::file_status status = std::filesystem::symlink_status(path, error);
  if (status.type() == std::filesystem::file_type::directory) {
    throw VaultError(path.string() + " is a directory");
  }
  if (std::filesystem::exists(status) && !overwrite) {
    throw VaultError(path.string() + " already exists; pass --overwrite to replace it");
  }
}

OutputFile::OutputFile(std::filesystem::path destination, std::uint64_t size, bool overwrite)
    : destination_(std::move(destination)) {
  check_destination(destination_, overwrite);
  const std::filesystem::path parent = parent_of(destination_);
  std::error_code error;
  std::filesystem::create_directories(parent, error);
  if (error) {
    throw VaultError("cannot create " + parent.string() + ": " + error.message());
  }
  const std::string pattern =
      (parent / ("." + destination_.filename().string() + ".XXXXXX" + std::string(kPartSuffix))).string();
  std::vector<char> name(pattern.begin(), pattern.end());
  name.push_back('\0');
  const int fd = ::mkostemps(name.data(), static_cast<int>(kPartSuffix.size()), O_CLOEXEC);
  if (fd < 0) {
    throw VaultError(errno_message("cannot create a temporary file next to " + destination_.string()));
  }
  fd_.reset(fd);
  part_ = name.data();
  if (::ftruncate(fd_.get(), static_cast<off_t>(size)) != 0) {
    const std::string message = errno_message("cannot allocate " + part_.string());
    discard();
    throw VaultError(message);
  }
}

OutputFile::~OutputFile() {
  discard();
}

void OutputFile::write_at(ByteView data, std::uint64_t offset) const {
  write_all_at(fd_.get(), data, offset, part_.string());
}

void OutputFile::finish(bool overwrite, std::int64_t mtime_ns, std::uint32_t mode) {
  const std::array<timespec, 2> times{timespec{0, UTIME_NOW}, to_timespec(mtime_ns)};
  if (::fchmod(fd_.get(), static_cast<mode_t>(mode & kRestoredModeBits)) != 0 ||
      ::futimens(fd_.get(), times.data()) != 0 || ::fsync(fd_.get()) != 0) {
    throw VaultError(errno_message("cannot finish " + part_.string()));
  }
  fd_.reset();
  if (overwrite) {
    if (::rename(part_.c_str(), destination_.c_str()) != 0) {
      throw VaultError(errno_message("cannot move the restored file to " + destination_.string()));
    }
  } else if (::link(part_.c_str(), destination_.c_str()) == 0) {
    ::unlink(part_.c_str());
  } else if (errno == EEXIST) {
    throw VaultError(destination_.string() + " already exists; pass --overwrite to replace it");
  } else {
    // The filesystem has no hard links: check, then rename (a tiny race instead of none).
    check_destination(destination_, false);
    if (::rename(part_.c_str(), destination_.c_str()) != 0) {
      throw VaultError(errno_message("cannot move the restored file to " + destination_.string()));
    }
  }
  part_.clear();
  sync_directory(parent_of(destination_));
}

void OutputFile::discard() noexcept {
  fd_.reset();
  if (!part_.empty()) {
    ::unlink(part_.c_str());
    part_.clear();
  }
}

}  // namespace tgvault
