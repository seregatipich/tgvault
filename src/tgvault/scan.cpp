#include <algorithm>
#include <sys/stat.h>
#include <system_error>

#include <tgvault/catalog.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>
#include <tgvault/scan.hpp>

namespace tgvault {

namespace {

constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
constexpr std::uint32_t kPermissionBits = 07777;

PutFile describe(const std::filesystem::path& path, std::string name, const struct stat& info) {
  return {path, std::move(name), static_cast<std::uint64_t>(info.st_size),
          static_cast<std::int64_t>(info.st_mtim.tv_sec) * kNanosPerSecond + info.st_mtim.tv_nsec,
          static_cast<std::uint32_t>(info.st_mode) & kPermissionBits};
}

/// The last component of `path`, resolving "." and ".." through the real path.
std::string base_name(const std::filesystem::path& path) {
  std::filesystem::path name = path.filename();
  if (name.empty() || name == "." || name == "..") {
    std::error_code error;
    name = std::filesystem::weakly_canonical(std::filesystem::absolute(path), error).filename();
  }
  if (name.empty()) {
    throw VaultError("cannot name " + path.string() + " in the vault; pass --name");
  }
  return name.string();
}

void scan_directory(const std::filesystem::path& root, const std::string& prefix, ScanResult& result) {
  std::error_code error;
  std::filesystem::recursive_directory_iterator it(root, error);
  const std::filesystem::recursive_directory_iterator end;
  for (; !error && it != end; it.increment(error)) {
    const std::filesystem::path& path = it->path();
    struct stat info {};
    if (::lstat(path.c_str(), &info) != 0) {
      throw VaultError(errno_message("cannot read " + path.string()));
    }
    if (S_ISDIR(info.st_mode)) {
      continue;
    }
    if (!S_ISREG(info.st_mode)) {
      ++result.skipped;
      continue;
    }
    result.files.push_back(describe(path, prefix + "/" + path.lexically_relative(root).generic_string(), info));
  }
  if (error) {
    throw VaultError("cannot read " + root.string() + ": " + error.message());
  }
}

}  // namespace

ScanResult scan_paths(std::span<const std::filesystem::path> paths, const std::optional<std::string>& name) {
  if (name && paths.size() != 1) {
    throw VaultError("--name needs exactly one PATH");
  }
  ScanResult result;
  for (const std::filesystem::path& path : paths) {
    struct stat info {};
    if (::stat(path.c_str(), &info) != 0) {
      throw VaultError(errno_message("cannot read " + path.string()));
    }
    const std::string base = name ? *name : base_name(path);
    if (S_ISREG(info.st_mode)) {
      result.files.push_back(describe(path, base, info));
    } else if (S_ISDIR(info.st_mode)) {
      scan_directory(path, base, result);
    } else {
      throw VaultError(path.string() + " is neither a file nor a directory");
    }
  }
  std::ranges::sort(result.files, {}, &PutFile::name);
  for (std::size_t i = 0; i < result.files.size(); ++i) {
    validate_name(result.files[i].name);
    if (i > 0 && result.files[i].name == result.files[i - 1].name) {
      throw VaultError("two files would be stored as '" + result.files[i].name + "'");
    }
  }
  return result;
}

}  // namespace tgvault
