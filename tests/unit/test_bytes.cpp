#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;

constexpr std::string_view kWhat = "the test record";

Bytes written(const std::function<void(Writer&)>& write) {
  Writer writer;
  write(writer);
  return writer.data();
}

std::string reader_error(const Bytes& input, const std::function<void(Reader&)>& read) {
  return error_of<IntegrityError>([&] {
    Reader reader(input, kWhat);
    read(reader);
  });
}

std::string malformed(std::string_view why) {
  return std::string(kWhat) + " is malformed: " + std::string(why);
}

TEST(Writer, U8WritesOneByte) {
  EXPECT_EQ(written([](Writer& w) { w.u8(0xab); }), (Bytes{0xab}));
}

TEST(Writer, U32IsLittleEndian) {
  EXPECT_EQ(written([](Writer& w) { w.u32(0x01020304); }), (Bytes{0x04, 0x03, 0x02, 0x01}));
}

TEST(Writer, U64IsLittleEndian) {
  EXPECT_EQ(written([](Writer& w) { w.u64(0x0102030405060708); }),
            (Bytes{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}));
}

TEST(Writer, UvarintEncodingsAreExact) {
  constexpr std::uint64_t kMax = std::numeric_limits<std::uint64_t>::max();
  EXPECT_EQ(written([](Writer& w) { w.uvarint(0); }), (Bytes{0x00}));
  EXPECT_EQ(written([](Writer& w) { w.uvarint(127); }), (Bytes{0x7f}));
  EXPECT_EQ(written([](Writer& w) { w.uvarint(128); }), (Bytes{0x80, 0x01}));
  EXPECT_EQ(written([](Writer& w) { w.uvarint(std::numeric_limits<std::uint32_t>::max()); }),
            (Bytes{0xff, 0xff, 0xff, 0xff, 0x0f}));
  EXPECT_EQ(written([](Writer& w) { w.uvarint(kMax); }),
            (Bytes{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}));
}

TEST(Writer, SvarintUsesZigzag) {
  EXPECT_EQ(written([](Writer& w) { w.svarint(0); }), (Bytes{0x00}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(-1); }), (Bytes{0x01}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(1); }), (Bytes{0x02}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(-64); }), (Bytes{0x7f}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(64); }), (Bytes{0x80, 0x01}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(std::numeric_limits<std::int64_t>::max()); }),
            (Bytes{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}));
  EXPECT_EQ(written([](Writer& w) { w.svarint(std::numeric_limits<std::int64_t>::min()); }),
            (Bytes{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}));
}

TEST(Writer, StrAndBlobArePrefixedWithTheirLength) {
  EXPECT_EQ(written([](Writer& w) { w.str("abc"); }), (Bytes{0x03, 'a', 'b', 'c'}));
  EXPECT_EQ(written([](Writer& w) { w.blob(Bytes{0x01, 0x02}); }), (Bytes{0x02, 0x01, 0x02}));
  EXPECT_EQ(written([](Writer& w) { w.str(""); }), (Bytes{0x00}));
}

TEST(Writer, RawAppendsBytesAsTheyAre) {
  EXPECT_EQ(written([](Writer& w) {
              w.raw(Bytes{0x01, 0x02});
              w.raw(Bytes{});
              w.raw(Bytes{0x03});
            }),
            (Bytes{0x01, 0x02, 0x03}));
}

TEST(Writer, TakeMovesTheBufferOut) {
  Writer writer;
  writer.u8(0x2a);
  EXPECT_EQ(std::move(writer).take(), (Bytes{0x2a}));
}

TEST(Reader, RoundTripsFixedWidthIntegers) {
  Writer writer;
  writer.u8(0xfe);
  writer.u32(0xdeadbeef);
  writer.u64(0x0123456789abcdef);
  Reader reader(writer.data(), kWhat);
  EXPECT_EQ(reader.u8(), 0xfe);
  EXPECT_EQ(reader.u32(), 0xdeadbeef);
  EXPECT_EQ(reader.u64(), 0x0123456789abcdef);
  reader.expect_end();
}

TEST(Reader, RoundTripsUvarints) {
  const std::vector<std::uint64_t> values{0, 127, 128, std::numeric_limits<std::uint32_t>::max(),
                                          std::numeric_limits<std::uint64_t>::max()};
  Writer writer;
  for (const std::uint64_t value : values) {
    writer.uvarint(value);
  }
  Reader reader(writer.data(), kWhat);
  for (const std::uint64_t value : values) {
    EXPECT_EQ(reader.uvarint(), value);
  }
  reader.expect_end();
}

TEST(Reader, RoundTripsSvarints) {
  const std::vector<std::int64_t> values{
      0, 1, -1, -64, 64, std::numeric_limits<std::int64_t>::min(), std::numeric_limits<std::int64_t>::max()};
  Writer writer;
  for (const std::int64_t value : values) {
    writer.svarint(value);
  }
  Reader reader(writer.data(), kWhat);
  for (const std::int64_t value : values) {
    EXPECT_EQ(reader.svarint(), value);
  }
  reader.expect_end();
}

TEST(Reader, RoundTripsTheLargestUvarint32) {
  Writer writer;
  writer.uvarint(std::numeric_limits<std::uint32_t>::max());
  Reader reader(writer.data(), kWhat);
  EXPECT_EQ(reader.uvarint32(), std::numeric_limits<std::uint32_t>::max());
  reader.expect_end();
}

TEST(Reader, RoundTripsStringsAndBytes) {
  const std::array<std::uint8_t, 4> fixed{9, 8, 7, 6};
  Writer writer;
  writer.str("hello");
  writer.blob(Bytes{0x00, 0xff});
  writer.raw(Bytes{0x11, 0x22});
  writer.raw(fixed);
  Reader reader(writer.data(), kWhat);
  EXPECT_EQ(reader.str(), "hello");
  const ByteView blob = reader.blob();
  EXPECT_EQ(Bytes(blob.begin(), blob.end()), (Bytes{0x00, 0xff}));
  const ByteView raw = reader.raw(2);
  EXPECT_EQ(Bytes(raw.begin(), raw.end()), (Bytes{0x11, 0x22}));
  EXPECT_EQ(reader.array<4>(), fixed);
  EXPECT_EQ(reader.remaining(), 0U);
  reader.expect_end();
}

TEST(Reader, RawReturnsAViewIntoTheInput) {
  const Bytes input{1, 2, 3};
  Reader reader(input, kWhat);
  EXPECT_EQ(reader.raw(2).data(), input.data());
  EXPECT_EQ(reader.raw(0).size(), 0U);
}

TEST(Reader, RemainingCountsUnreadBytes) {
  const Bytes input{1, 2, 3, 4, 5};
  Reader reader(input, kWhat);
  EXPECT_EQ(reader.remaining(), 5U);
  static_cast<void>(reader.u8());
  EXPECT_EQ(reader.remaining(), 4U);
  static_cast<void>(reader.u32());
  EXPECT_EQ(reader.remaining(), 0U);
}

TEST(Reader, RejectsTruncatedInputForEveryReader) {
  struct Case {
    std::string name;
    Bytes input;
    std::function<void(Reader&)> read;
  };
  const std::vector<Case> cases{
      {"u8", {}, [](Reader& r) { static_cast<void>(r.u8()); }},
      {"u32", {1, 2, 3}, [](Reader& r) { static_cast<void>(r.u32()); }},
      {"u64", {1, 2, 3, 4, 5, 6, 7}, [](Reader& r) { static_cast<void>(r.u64()); }},
      {"uvarint", {0x80}, [](Reader& r) { static_cast<void>(r.uvarint()); }},
      {"uvarint empty", {}, [](Reader& r) { static_cast<void>(r.uvarint()); }},
      {"svarint", {0xff, 0xff}, [](Reader& r) { static_cast<void>(r.svarint()); }},
      {"uvarint32", {0x80, 0x80}, [](Reader& r) { static_cast<void>(r.uvarint32()); }},
      {"raw", {1, 2}, [](Reader& r) { static_cast<void>(r.raw(3)); }},
      {"array", {1, 2, 3}, [](Reader& r) { static_cast<void>(r.array<4>()); }},
      {"str length", {}, [](Reader& r) { static_cast<void>(r.str()); }},
      {"blob length", {0x81}, [](Reader& r) { static_cast<void>(r.blob()); }},
      {"count", {}, [](Reader& r) { static_cast<void>(r.count(1)); }},
  };
  for (const Case& test_case : cases) {
    SCOPED_TRACE(test_case.name);
    EXPECT_EQ(reader_error(test_case.input, test_case.read), malformed("it ends too early"));
  }
}

TEST(Reader, RejectsALengthPastTheEnd) {
  EXPECT_EQ(reader_error({0x03, 'a', 'b'}, [](Reader& r) { static_cast<void>(r.str()); }),
            malformed("a length points past the end"));
  EXPECT_EQ(reader_error({0x02, 0x01}, [](Reader& r) { static_cast<void>(r.blob()); }),
            malformed("a length points past the end"));
}

TEST(Reader, RejectsANonMinimalUvarint) {
  EXPECT_EQ(reader_error({0x80, 0x00}, [](Reader& r) { static_cast<void>(r.uvarint()); }),
            malformed("a varint is not minimally encoded"));
  EXPECT_EQ(reader_error({0xff, 0x80, 0x00}, [](Reader& r) { static_cast<void>(r.uvarint()); }),
            malformed("a varint is not minimally encoded"));
}

TEST(Reader, RejectsAUvarintOverflowing64Bits) {
  const Bytes tenth_group_too_big{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02};
  EXPECT_EQ(reader_error(tenth_group_too_big, [](Reader& r) { static_cast<void>(r.uvarint()); }),
            malformed("a varint overflows 64 bits"));
  const Bytes eleven_bytes{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x81, 0x00};
  EXPECT_EQ(reader_error(eleven_bytes, [](Reader& r) { static_cast<void>(r.uvarint()); }),
            malformed("a varint is too long"));
}

TEST(Reader, RejectsAUvarint32Above32Bits) {
  const Bytes two_to_32{0x80, 0x80, 0x80, 0x80, 0x10};
  EXPECT_EQ(reader_error(two_to_32, [](Reader& r) { static_cast<void>(r.uvarint32()); }),
            malformed("a 32-bit field is out of range"));
}

TEST(Reader, CountAcceptsWhatTheRestCanHold) {
  const Bytes input{0x02, 1, 2, 3, 4, 5, 6, 7, 8};
  Reader reader(input, kWhat);
  EXPECT_EQ(reader.count(4), 2U);
}

TEST(Reader, RejectsACountLargerThanTheData) {
  const Bytes input{0x03, 1, 2, 3, 4, 5, 6, 7, 8};
  EXPECT_EQ(reader_error(input, [](Reader& r) { static_cast<void>(r.count(4)); }),
            malformed("an element count is larger than the data"));
}

TEST(Reader, CountOfZeroSizeElementsIsBoundedByTheRemainingBytes) {
  EXPECT_EQ(reader_error({0x03, 1, 2}, [](Reader& r) { static_cast<void>(r.count(0)); }),
            malformed("an element count is larger than the data"));
  const Bytes input{0x02, 1, 2};
  Reader reader(input, kWhat);
  EXPECT_EQ(reader.count(0), 2U);
}

TEST(Reader, ExpectEndRejectsTrailingBytes) {
  EXPECT_EQ(reader_error({0x01, 0x02},
                         [](Reader& r) {
                           static_cast<void>(r.u8());
                           r.expect_end();
                         }),
            malformed("it has trailing bytes"));
}

TEST(Bytes, ToHexIsLowercase) {
  EXPECT_EQ(to_hex(Bytes{0x00, 0x0f, 0xab, 0xff}), "000fabff");
  EXPECT_EQ(to_hex(Bytes{}), "");
}

TEST(Bytes, AsBytesAndAsCharsViewTheSameMemory) {
  const std::string text{"tg\0vault", 8};
  const ByteView bytes = as_bytes(text);
  EXPECT_EQ(bytes.size(), text.size());
  EXPECT_EQ(static_cast<const void*>(bytes.data()), static_cast<const void*>(text.data()));
  EXPECT_EQ(bytes[0], 't');
  const std::string_view chars = as_chars(bytes);
  EXPECT_EQ(chars, text);
  EXPECT_EQ(static_cast<const void*>(chars.data()), static_cast<const void*>(text.data()));
}

}  // namespace
}  // namespace tgvault
