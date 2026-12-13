#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include <tgvault/bytes.hpp>
#include <tgvault/crypto.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::test_keys;

constexpr std::string_view kLogNError = "the scrypt cost log2(N) must be between 10 and 17";

Bytes sealed_by(const VaultKeys& keys, ByteView plaintext, ByteView aad = {}) {
  Bytes out;
  keys.seal(plaintext, aad, out);
  return out;
}

bool opens(const VaultKeys& keys, ByteView sealed, ByteView aad = {}) {
  Bytes plaintext;
  return keys.open(sealed, aad, plaintext);
}

Salt salt_of(std::uint8_t byte) {
  Salt salt{};
  salt.fill(byte);
  return salt;
}

TEST(VaultKeys, SameInputsGiveTheSameKeys) {
  const VaultKeys first = test_keys();
  const VaultKeys second = test_keys();
  const Bytes probe = testing::random_bytes(100, 1);
  EXPECT_EQ(first.gear(), second.gear());
  EXPECT_EQ(first.chunk_id(probe), second.chunk_id(probe));
  EXPECT_TRUE(opens(second, sealed_by(first, probe)));
}

TEST(VaultKeys, AnotherPassphraseGivesOtherKeys) {
  const VaultKeys first = test_keys("one passphrase");
  const VaultKeys second = test_keys("another passphrase");
  const Bytes probe = testing::random_bytes(100, 1);
  EXPECT_NE(first.gear(), second.gear());
  EXPECT_NE(first.chunk_id(probe), second.chunk_id(probe));
  EXPECT_FALSE(opens(second, sealed_by(first, probe)));
}

TEST(VaultKeys, AnotherSaltGivesOtherKeys) {
  const VaultKeys first = test_keys("same", 1);
  const VaultKeys second = test_keys("same", 2);
  const Bytes probe = testing::random_bytes(100, 1);
  EXPECT_NE(first.gear(), second.gear());
  EXPECT_NE(first.chunk_id(probe), second.chunk_id(probe));
  EXPECT_FALSE(opens(second, sealed_by(first, probe)));
}

TEST(VaultKeys, AnotherCostGivesOtherKeys) {
  const VaultKeys cheap("same", salt_of(1), VaultKeys::kMinLogN);
  const VaultKeys dearer("same", salt_of(1), VaultKeys::kMinLogN + 1);
  EXPECT_NE(cheap.gear(), dearer.gear());
}

TEST(VaultKeys, KeepsSaltAndCost) {
  const VaultKeys keys("pass", salt_of(5), VaultKeys::kMinLogN);
  EXPECT_EQ(keys.salt(), salt_of(5));
  EXPECT_EQ(keys.log_n(), VaultKeys::kMinLogN);
}

TEST(VaultKeys, RejectsAnEmptyPassphrase) {
  EXPECT_EQ(error_of<VaultError>([] { static_cast<void>(VaultKeys("", salt_of(1), VaultKeys::kMinLogN)); }),
            "the passphrase must not be empty");
}

TEST(VaultKeys, RejectsACostBelowTheMinimum) {
  EXPECT_EQ(error_of<VaultError>([] { static_cast<void>(VaultKeys("pass", salt_of(1), VaultKeys::kMinLogN - 1)); }),
            kLogNError);
}

TEST(VaultKeys, RejectsACostAboveTheMaximum) {
  EXPECT_EQ(error_of<VaultError>([] { static_cast<void>(VaultKeys("pass", salt_of(1), VaultKeys::kMaxLogN + 1)); }),
            kLogNError);
}

TEST(VaultKeys, GenerateUsesAFreshSaltAndKeepsTheCost) {
  const VaultKeys first = VaultKeys::generate("pass", VaultKeys::kMinLogN);
  const VaultKeys second = VaultKeys::generate("pass", VaultKeys::kMinLogN);
  EXPECT_NE(first.salt(), second.salt());
  EXPECT_NE(first.gear(), second.gear());
  EXPECT_EQ(first.log_n(), VaultKeys::kMinLogN);
  const VaultKeys again("pass", first.salt(), first.log_n());
  EXPECT_EQ(again.gear(), first.gear());
}

TEST(Seal, RoundTripsWithoutAad) {
  const VaultKeys keys = test_keys();
  const Bytes plaintext = testing::random_bytes(1000, 2);
  const Bytes sealed = sealed_by(keys, plaintext);
  EXPECT_EQ(sealed.size(), plaintext.size() + kSealOverhead);
  Bytes opened;
  ASSERT_TRUE(keys.open(sealed, {}, opened));
  EXPECT_EQ(opened, plaintext);
}

TEST(Seal, RoundTripsWithAad) {
  const VaultKeys keys = test_keys();
  const Bytes plaintext = testing::random_bytes(1000, 2);
  const ByteView aad = as_bytes("pack 42");
  Bytes opened;
  ASSERT_TRUE(keys.open(sealed_by(keys, plaintext, aad), aad, opened));
  EXPECT_EQ(opened, plaintext);
}

TEST(Seal, RoundTripsAnEmptyPlaintext) {
  const VaultKeys keys = test_keys();
  const Bytes sealed = sealed_by(keys, {});
  EXPECT_EQ(sealed.size(), kSealOverhead);
  Bytes opened{1, 2, 3};
  ASSERT_TRUE(keys.open(sealed, {}, opened));
  EXPECT_TRUE(opened.empty());
}

TEST(Seal, AppendsToOutWithoutClearingIt) {
  const VaultKeys keys = test_keys();
  const Bytes plaintext = testing::random_bytes(50, 3);
  const Bytes prefix{0xaa, 0xbb, 0xcc};
  Bytes out = prefix;
  keys.seal(plaintext, {}, out);
  ASSERT_EQ(out.size(), prefix.size() + plaintext.size() + kSealOverhead);
  EXPECT_EQ(Bytes(out.begin(), out.begin() + 3), prefix);
  Bytes opened;
  ASSERT_TRUE(keys.open(ByteView(out).subspan(prefix.size()), {}, opened));
  EXPECT_EQ(opened, plaintext);
}

TEST(Seal, TwoSealsOfOnePlaintextDiffer) {
  const VaultKeys keys = test_keys();
  const Bytes plaintext = testing::random_bytes(50, 3);
  const Bytes first = sealed_by(keys, plaintext);
  const Bytes second = sealed_by(keys, plaintext);
  EXPECT_NE(first, second);
  EXPECT_NE(Bytes(first.begin(), first.begin() + kNonceSize), Bytes(second.begin(), second.begin() + kNonceSize));
}

TEST(Open, RejectsAFlippedBitInEveryPart) {
  const VaultKeys keys = test_keys();
  const Bytes sealed = sealed_by(keys, testing::random_bytes(64, 4));
  // Outer nonce, inner nonce, inner ciphertext, inner tag and outer tag.
  const std::array<std::size_t, 10> positions{0,
                                              kNonceSize - 1,
                                              kNonceSize,
                                              2 * kNonceSize - 1,
                                              2 * kNonceSize,
                                              2 * kNonceSize + 63,
                                              sealed.size() - 2 * kTagSize,
                                              sealed.size() - kTagSize - 1,
                                              sealed.size() - kTagSize,
                                              sealed.size() - 1};
  for (const std::size_t position : positions) {
    SCOPED_TRACE(position);
    Bytes damaged = sealed;
    damaged.at(position) ^= 0x01U;
    EXPECT_FALSE(opens(keys, damaged));
  }
}

TEST(Open, RejectsWrongAad) {
  const VaultKeys keys = test_keys();
  const Bytes sealed = sealed_by(keys, testing::random_bytes(64, 4), as_bytes("pack 1"));
  EXPECT_FALSE(opens(keys, sealed, as_bytes("pack 2")));
  EXPECT_FALSE(opens(keys, sealed));
  EXPECT_FALSE(opens(keys, sealed_by(keys, testing::random_bytes(64, 4)), as_bytes("pack 1")));
}

TEST(Open, RejectsInputShorterThanTheOverhead) {
  const VaultKeys keys = test_keys();
  const Bytes sealed = sealed_by(keys, {});
  EXPECT_FALSE(opens(keys, ByteView(sealed).first(kSealOverhead - 1)));
  EXPECT_FALSE(opens(keys, {}));
}

TEST(Open, RejectsATruncatedSeal) {
  const VaultKeys keys = test_keys();
  const Bytes sealed = sealed_by(keys, testing::random_bytes(64, 4));
  EXPECT_FALSE(opens(keys, ByteView(sealed).first(sealed.size() - 1)));
}

TEST(Open, RejectsAnotherKey) {
  const Bytes sealed = sealed_by(test_keys("first"), testing::random_bytes(64, 4));
  EXPECT_FALSE(opens(test_keys("second"), sealed));
}

TEST(ChunkId, IsDeterministicAndKeyed) {
  const VaultKeys keys = test_keys();
  const Bytes data = testing::random_bytes(500, 5);
  const ChunkId id = keys.chunk_id(data);
  EXPECT_EQ(id.size(), kChunkIdSize);
  EXPECT_EQ(keys.chunk_id(data), id);
  EXPECT_NE(test_keys("other").chunk_id(data), id);
  Bytes changed = data;
  changed.back() ^= 0x01U;
  EXPECT_NE(keys.chunk_id(changed), id);
}

TEST(ChunkIdHash, UsesTheFirstEightBytes) {
  ChunkId first{};
  first.fill(0x11);
  ChunkId second = first;
  second.back() = 0x22;
  EXPECT_EQ(ChunkIdHash{}(first), ChunkIdHash{}(second));
  second.front() = 0x22;
  EXPECT_NE(ChunkIdHash{}(first), ChunkIdHash{}(second));
}

TEST(RandomBytes, FillsTheAskedSize) {
  Bytes empty;
  tgvault::random_bytes(empty);
  EXPECT_TRUE(empty.empty());
  Bytes first(64);
  Bytes second(64);
  tgvault::random_bytes(first);
  tgvault::random_bytes(second);
  EXPECT_EQ(first.size(), 64U);
  EXPECT_NE(first, second);
  EXPECT_NE(first, Bytes(64));
}

}  // namespace
}  // namespace tgvault
