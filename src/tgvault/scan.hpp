#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace tgvault {

/// A local file to store and its name in the vault.
struct PutFile {
  std::filesystem::path path;
  std::string name;
  std::uint64_t size = 0;
  std::int64_t mtime_ns = 0;
  std::uint32_t mode = 0;
};

/// What scan_paths found.
struct ScanResult {
  std::vector<PutFile> files;  ///< Sorted by name.
  std::size_t skipped = 0;     ///< Directory entries that are not regular files (symlinks, sockets...).
};

/// Expands files and directories into the files to store.
///
/// A file is named `name` or its file name; a directory's files are named
/// "<name or directory name>/<path inside it>", recursively. Symlinks named on the command
/// line are followed; symlinks inside directories are skipped. Throws VaultError for unreadable
/// paths, invalid or duplicate names, or `name` with more than one path.
ScanResult scan_paths(std::span<const std::filesystem::path> paths, const std::optional<std::string>& name);

}  // namespace tgvault
