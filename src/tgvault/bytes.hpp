#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tgvault {

using Bytes = std::vector<std::uint8_t>;
using ByteView = std::span<const std::uint8_t>;
using MutableByteView = std::span<std::uint8_t>;

/// The characters of `text` as bytes, without copying.
[[nodiscard]] ByteView as_bytes(std::string_view text) noexcept;

/// The bytes of `data` as characters, without copying.
[[nodiscard]] std::string_view as_chars(ByteView data) noexcept;

/// Lowercase hexadecimal form of `data`.
[[nodiscard]] std::string to_hex(ByteView data);

/// Appends little-endian integers, LEB128 varints and length-prefixed strings to a buffer.
///
/// The binary formats of the catalog, the root and the segments are written with it and read
/// back with Reader.
class Writer {
 public:
  void u8(std::uint8_t value);
  void u32(std::uint32_t value);
  void u64(std::uint64_t value);
  /// Unsigned LEB128.
  void uvarint(std::uint64_t value);
  /// Zigzag-encoded LEB128.
  void svarint(std::int64_t value);
  /// Bytes as they are, without a length.
  void raw(ByteView data);
  /// A uvarint length followed by the bytes.
  void str(std::string_view text);
  /// A uvarint length followed by the bytes.
  void blob(ByteView data);

  [[nodiscard]] const Bytes& data() const noexcept { return out_; }
  [[nodiscard]] Bytes take() && noexcept { return std::move(out_); }

 private:
  Bytes out_;
};

/// Reads what Writer wrote. Every read is bounds-checked; malformed input throws IntegrityError
/// naming `what`, so corrupt or hostile data can never read out of bounds or allocate without limit.
class Reader {
 public:
  /// @param data Encoded bytes; they must outlive the reader.
  /// @param what Name of the structure for error messages, e.g. "the vault root".
  Reader(ByteView data, std::string_view what) noexcept : data_(data), what_(what) {}

  std::uint8_t u8();
  std::uint32_t u32();
  std::uint64_t u64();
  std::uint64_t uvarint();
  std::int64_t svarint();
  /// A uvarint that must fit in 32 bits.
  std::uint32_t uvarint32();
  /// The next `size` bytes, as a view into the input.
  ByteView raw(std::size_t size);
  std::string str();
  ByteView blob();

  template <std::size_t N>
  std::array<std::uint8_t, N> array() {
    std::array<std::uint8_t, N> out{};
    const ByteView bytes = raw(N);
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
  }

  /// A uvarint element count, rejected when the rest of the input cannot hold that many elements
  /// of at least `min_element_size` bytes.
  std::size_t count(std::size_t min_element_size);

  [[nodiscard]] std::size_t remaining() const noexcept { return data_.size() - pos_; }

  /// Throws unless every byte was consumed.
  void expect_end() const;

  /// Throws IntegrityError("<what> is malformed: <why>").
  [[noreturn]] void fail(std::string_view why) const;

 private:
  ByteView data_;
  std::size_t pos_ = 0;
  std::string_view what_;
};

}  // namespace tgvault
