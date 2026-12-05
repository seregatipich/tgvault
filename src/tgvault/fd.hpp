#pragma once

#include <cerrno>
#include <cstdint>
#include <string>
#include <system_error>
#include <unistd.h>
#include <utility>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

/// Owns a POSIX file descriptor and closes it on destruction.
class UniqueFd {
 public:
  UniqueFd() = default;
  explicit UniqueFd(int fd) noexcept : fd_(fd) {}
  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;
  UniqueFd(UniqueFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  UniqueFd& operator=(UniqueFd&& other) noexcept {
    if (this != &other) {
      reset(std::exchange(other.fd_, -1));
    }
    return *this;
  }
  ~UniqueFd() { reset(); }

  [[nodiscard]] int get() const noexcept { return fd_; }
  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

  void reset(int fd = -1) noexcept {
    if (fd_ >= 0) {
      ::close(fd_);
    }
    fd_ = fd;
  }

 private:
  int fd_ = -1;
};

/// "<what>: <strerror(errno)>", read from errno at the call.
inline std::string errno_message(const std::string& what) {
  return what + ": " + std::error_code(errno, std::generic_category()).message();
}

/// Reads exactly `out.size()` bytes at `offset`, retrying short reads and EINTR.
/// @return false at end of file before `out` is full; throws VaultError on I/O errors.
inline bool read_exact_at(int fd, MutableByteView out, std::uint64_t offset, const std::string& what) {
  std::size_t done = 0;
  while (done < out.size()) {
    const MutableByteView rest = out.subspan(done);
    const ssize_t n = ::pread(fd, rest.data(), rest.size(), static_cast<off_t>(offset + done));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      throw VaultError(errno_message("cannot read " + what));
    }
    if (n == 0) {
      return false;
    }
    done += static_cast<std::size_t>(n);
  }
  return true;
}

/// Writes all of `data` at `offset`, retrying short writes and EINTR; throws VaultError.
inline void write_all_at(int fd, ByteView data, std::uint64_t offset, const std::string& what) {
  std::size_t done = 0;
  while (done < data.size()) {
    const ByteView rest = data.subspan(done);
    const ssize_t n = ::pwrite(fd, rest.data(), rest.size(), static_cast<off_t>(offset + done));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      throw VaultError(errno_message("cannot write " + what));
    }
    done += static_cast<std::size_t>(n);
  }
}

}  // namespace tgvault
