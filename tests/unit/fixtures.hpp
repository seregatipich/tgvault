#pragma once

// Fixtures shared by the unit tests: deterministic data, fast keys, temporary directories,
// file helpers and exception capture.

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <utility>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/crypto.hpp>

namespace tgvault::testing {

/// `size` pseudo-random bytes; the same seed gives the same bytes.
inline Bytes random_bytes(std::size_t size, std::uint64_t seed) {
  std::mt19937_64 engine(seed);
  Bytes out(size);
  std::uint64_t word = 0;
  for (std::size_t i = 0; i < size; ++i) {
    if (i % 8 == 0) {
      word = engine();
    }
    out[i] = static_cast<std::uint8_t>(word >> (8 * (i % 8)));
  }
  return out;
}

/// Keys at the cheapest scrypt cost, so tests stay fast. The same passphrase and salt byte
/// give the same keys.
inline VaultKeys test_keys(std::string_view passphrase = "test passphrase", std::uint8_t salt_byte = 7) {
  Salt salt{};
  salt.fill(salt_byte);
  return {passphrase, salt, VaultKeys::kMinLogN};
}

/// Runs `action`, which must throw `Error`, and returns the error's message. Records a test
/// failure and returns "" when nothing is thrown; any other exception propagates to gtest.
template <typename Error, typename Action>
std::string error_of(Action&& action) {
  try {
    std::forward<Action>(action)();
  } catch (const Error& error) {
    return error.what();
  }
  ADD_FAILURE() << "expected an exception, but none was thrown";
  return {};
}

/// Polls `condition` every millisecond until it holds; false once `limit` passed. For a test
/// hook that must hold a call until another thread got somewhere.
template <typename Condition>
bool wait_until(const Condition& condition, std::chrono::milliseconds limit = std::chrono::seconds(10)) {
  const auto deadline = std::chrono::steady_clock::now() + limit;
  while (!condition()) {
    if (std::chrono::steady_clock::now() >= deadline) {
      return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

/// A fresh directory under the system temp directory, removed with its contents.
class TempDir {
 public:
  TempDir() {
    std::string pattern = (std::filesystem::temp_directory_path() / "tgvault-test-XXXXXX").string();
    if (::mkdtemp(pattern.data()) == nullptr) {
      throw std::runtime_error("mkdtemp failed");
    }
    path_ = pattern;
  }
  TempDir(const TempDir&) = delete;
  TempDir(TempDir&&) = delete;
  TempDir& operator=(const TempDir&) = delete;
  TempDir& operator=(TempDir&&) = delete;
  ~TempDir() {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }

  [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
  [[nodiscard]] std::filesystem::path operator/(std::string_view name) const { return path_ / name; }

 private:
  std::filesystem::path path_;
};

/// Creates or replaces `path`, and its missing parent directories, with `data`.
inline void write_file(const std::filesystem::path& path, ByteView data) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  const std::string_view chars = as_chars(data);
  out.write(chars.data(), static_cast<std::streamsize>(chars.size()));
  if (!out) {
    throw std::runtime_error("cannot write " + path.string());
  }
}

/// The whole content of `path`.
inline Bytes read_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot read " + path.string());
  }
  const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  const ByteView bytes = as_bytes(text);
  return {bytes.begin(), bytes.end()};
}

/// Sets the modification time of `path` to `unix_ns` nanoseconds after the epoch.
inline void set_mtime(const std::filesystem::path& path, std::int64_t unix_ns) {
  constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
  const std::array<timespec, 2> times{
      timespec{.tv_sec = 0, .tv_nsec = UTIME_OMIT},
      timespec{.tv_sec = unix_ns / kNanosPerSecond, .tv_nsec = unix_ns % kNanosPerSecond}};
  if (::utimensat(AT_FDCWD, path.c_str(), times.data(), 0) != 0) {
    throw std::runtime_error("cannot set the mtime of " + path.string());
  }
}

}  // namespace tgvault::testing
