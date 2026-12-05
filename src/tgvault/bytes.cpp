#include <limits>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr unsigned kVarintGroupBits = 7;
constexpr std::uint8_t kVarintGroupMask = 0x7f;
constexpr std::uint8_t kVarintContinue = 0x80;
constexpr std::size_t kMaxVarintBytes = 10;

}  // namespace

ByteView as_bytes(std::string_view text) noexcept {
  return {reinterpret_cast<const std::uint8_t*>(text.data()), text.size()};  // NOLINT(*-reinterpret-cast)
}

std::string_view as_chars(ByteView data) noexcept {
  return {reinterpret_cast<const char*>(data.data()), data.size()};  // NOLINT(*-reinterpret-cast)
}

std::string to_hex(ByteView data) {
  static constexpr std::string_view kDigits = "0123456789abcdef";
  constexpr unsigned kNibble = 4;
  std::string out;
  out.reserve(data.size() * 2);
  for (const std::uint8_t byte : data) {
    out.push_back(kDigits[byte >> kNibble]);
    out.push_back(kDigits[byte & 0x0fU]);
  }
  return out;
}

void Writer::u8(std::uint8_t value) {
  out_.push_back(value);
}

void Writer::u32(std::uint32_t value) {
  for (unsigned shift = 0; shift < 32; shift += 8) {
    out_.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

void Writer::u64(std::uint64_t value) {
  for (unsigned shift = 0; shift < 64; shift += 8) {
    out_.push_back(static_cast<std::uint8_t>(value >> shift));
  }
}

void Writer::uvarint(std::uint64_t value) {
  while (value > kVarintGroupMask) {
    out_.push_back(static_cast<std::uint8_t>((value & kVarintGroupMask) | kVarintContinue));
    value >>= kVarintGroupBits;
  }
  out_.push_back(static_cast<std::uint8_t>(value));
}

void Writer::svarint(std::int64_t value) {
  const auto bits = static_cast<std::uint64_t>(value);
  uvarint((bits << 1U) ^ (value < 0 ? ~std::uint64_t{0} : std::uint64_t{0}));
}

void Writer::raw(ByteView data) {
  out_.insert(out_.end(), data.begin(), data.end());
}

void Writer::str(std::string_view text) {
  blob(as_bytes(text));
}

void Writer::blob(ByteView data) {
  uvarint(data.size());
  raw(data);
}

std::uint8_t Reader::u8() {
  return raw(1)[0];
}

std::uint32_t Reader::u32() {
  const ByteView bytes = raw(4);
  std::uint32_t value = 0;
  for (unsigned i = 0; i < 4; ++i) {
    value |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
  }
  return value;
}

std::uint64_t Reader::u64() {
  const ByteView bytes = raw(8);
  std::uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i) {
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  }
  return value;
}

std::uint64_t Reader::uvarint() {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < kMaxVarintBytes; ++i) {
    const std::uint8_t byte = u8();
    const std::uint64_t group = byte & kVarintGroupMask;
    const auto shift = static_cast<unsigned>(i * kVarintGroupBits);
    if (i == kMaxVarintBytes - 1 && group > 1) {
      fail("a varint overflows 64 bits");
    }
    value |= group << shift;
    if ((byte & kVarintContinue) == 0) {
      if (i > 0 && group == 0) {
        fail("a varint is not minimally encoded");
      }
      return value;
    }
  }
  fail("a varint is too long");
}

std::int64_t Reader::svarint() {
  const std::uint64_t bits = uvarint();
  const std::uint64_t magnitude = bits >> 1U;
  return static_cast<std::int64_t>((bits & 1U) != 0 ? ~magnitude : magnitude);
}

std::uint32_t Reader::uvarint32() {
  const std::uint64_t value = uvarint();
  if (value > std::numeric_limits<std::uint32_t>::max()) {
    fail("a 32-bit field is out of range");
  }
  return static_cast<std::uint32_t>(value);
}

ByteView Reader::raw(std::size_t size) {
  if (size > remaining()) {
    fail("it ends too early");
  }
  const ByteView out = data_.subspan(pos_, size);
  pos_ += size;
  return out;
}

std::string Reader::str() {
  return std::string(as_chars(blob()));
}

ByteView Reader::blob() {
  const std::uint64_t size = uvarint();
  if (size > remaining()) {
    fail("a length points past the end");
  }
  return raw(static_cast<std::size_t>(size));
}

std::size_t Reader::count(std::size_t min_element_size) {
  const std::uint64_t value = uvarint();
  const std::size_t room = min_element_size == 0 ? remaining() : remaining() / min_element_size;
  if (value > room) {
    fail("an element count is larger than the data");
  }
  return static_cast<std::size_t>(value);
}

void Reader::expect_end() const {
  if (remaining() != 0) {
    fail("it has trailing bytes");
  }
}

void Reader::fail(std::string_view why) const {
  throw IntegrityError(std::string(what_) + " is malformed: " + std::string(why));
}

}  // namespace tgvault
