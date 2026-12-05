#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>

#include <tgvault/bytes.hpp>
#include <tgvault/fd.hpp>

namespace tgvault {

/// Suffix of the temporary file a restore writes before moving it into place.
inline constexpr std::string_view kPartSuffix = ".tgvault-part";

/// A file being restored.
///
/// Bytes go to a private temporary file (mode 0600, O_EXCL) next to the destination, named
/// ".<name>.XXXXXX.tgvault-part" with the name shortened to fit 255 bytes, at any offset and
/// from any thread. seal() makes it durable, applies the stored permission bits and
/// modification time, and closes it; publish() moves it into place. Until then the destination
/// is untouched. An unpublished file is removed when the object is destroyed.
class OutputFile {
 public:
  /// Creates the temporary file sized `size` bytes, creating missing parent directories.
  /// Throws VaultError when the destination exists and `overwrite` is false, or on I/O errors.
  OutputFile(std::filesystem::path destination, std::uint64_t size, bool overwrite);
  OutputFile(const OutputFile&) = delete;
  OutputFile(OutputFile&&) = delete;
  OutputFile& operator=(const OutputFile&) = delete;
  OutputFile& operator=(OutputFile&&) = delete;
  ~OutputFile();

  /// Writes `data` at `offset`; safe to call concurrently for disjoint ranges.
  void write_at(ByteView data, std::uint64_t offset) const;

  /// fsyncs the file, sets its permission bits from `mode` and its mtime, and closes it; it
  /// keeps its temporary name until publish(). Throws VaultError on I/O errors.
  void seal(std::int64_t mtime_ns, std::uint32_t mode);

  /// Moves the sealed file to its destination. Without `overwrite` the move never replaces a
  /// file that appeared meanwhile (hard link, then unlink). The move survives a crash once the
  /// destination's directory is synced, which publish_all() does. Throws VaultError when the
  /// move fails, std::logic_error before seal().
  void publish(bool overwrite);

  [[nodiscard]] const std::filesystem::path& destination() const noexcept { return destination_; }

 private:
  void discard() noexcept;

  std::filesystem::path destination_;
  std::filesystem::path part_;
  UniqueFd fd_;
};

/// Publishes `files` in order (see OutputFile::publish), then fsyncs each of their directories
/// once. Rethrows the first failure; the files before it stay published.
void publish_all(std::span<const std::unique_ptr<OutputFile>> files, bool overwrite);

/// Throws VaultError("<path> already exists; pass --overwrite to replace it") when `path`
/// exists (a dangling symlink counts) and `overwrite` is false, or when it is a directory.
void check_destination(const std::filesystem::path& path, bool overwrite);

}  // namespace tgvault
