// Checks VaultKeys::seal() against the documented format with a separate implementation written
// straight on OpenSSL: scrypt, HKDF-Expand, then ChaCha20-Poly1305 around AES-256-GCM. It also
// checks the point of the cascade: either layer alone, with its key known, still protects the data.

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <gtest/gtest.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <tgvault/bytes.hpp>
#include <tgvault/crypto.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::test_keys;

constexpr std::string_view kPassphrase = "test passphrase";
constexpr std::uint8_t kSaltByte = 7;

struct CipherCtxFree {
  void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};
struct KdfCtxFree {
  void operator()(EVP_KDF_CTX* ctx) const noexcept { EVP_KDF_CTX_free(ctx); }
};
struct KdfFree {
  void operator()(EVP_KDF* kdf) const noexcept { EVP_KDF_free(kdf); }
};
using Key = std::array<std::uint8_t, kKeySize>;

/// The key test_keys() derives for `info`, recomputed from scratch.
Key derived_key(std::string_view info) {
  Salt salt{};
  salt.fill(kSaltByte);
  const std::uint64_t n = std::uint64_t{1} << VaultKeys::kMinLogN;
  Key master{};
  EXPECT_EQ(EVP_PBE_scrypt(kPassphrase.data(), kPassphrase.size(), salt.data(), salt.size(), n, 8, 1,
                           std::uint64_t{128} * 8 * (n + 3), master.data(), master.size()),
            1);
  const std::unique_ptr<EVP_KDF, KdfFree> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
  const std::unique_ptr<EVP_KDF_CTX, KdfCtxFree> ctx(EVP_KDF_CTX_new(kdf.get()));
  int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
  std::string digest = "SHA256";
  std::string info_copy(info);
  std::array<OSSL_PARAM, 5> params{
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, master.data(), master.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info_copy.data(), info_copy.size()),
      OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
      OSSL_PARAM_construct_end(),
  };
  Key key{};
  EXPECT_EQ(EVP_KDF_derive(ctx.get(), key.data(), key.size(), params.data()), 1);
  return key;
}

Key aes_key() {
  return derived_key("tgvault/3 aes-256-gcm");
}

Key chacha_key() {
  return derived_key("tgvault/3 chacha20-poly1305");
}

/// One AEAD layer: nonce | ciphertext | tag.
Bytes seal_layer(const EVP_CIPHER* cipher, const Key& key, ByteView plaintext, ByteView aad) {
  Bytes out(kNonceSize + plaintext.size() + kTagSize);
  EXPECT_EQ(RAND_bytes(out.data(), static_cast<int>(kNonceSize)), 1);
  const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  int written = 0;
  EXPECT_EQ(EVP_EncryptInit_ex2(ctx.get(), cipher, key.data(), out.data(), nullptr), 1);
  EXPECT_EQ(EVP_EncryptUpdate(ctx.get(), nullptr, &written, aad.data(), static_cast<int>(aad.size())), 1);
  EXPECT_EQ(
      EVP_EncryptUpdate(ctx.get(), &out.at(kNonceSize), &written, plaintext.data(), static_cast<int>(plaintext.size())),
      1);
  EXPECT_EQ(EVP_EncryptFinal_ex(ctx.get(), &out.at(kNonceSize), &written), 1);
  EXPECT_EQ(
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kTagSize), &out.at(out.size() - kTagSize)),
      1);
  return out;
}

/// Opens one AEAD layer; false when it fails authentication.
bool open_layer(const EVP_CIPHER* cipher, const Key& key, ByteView sealed, ByteView aad, Bytes& plaintext) {
  if (sealed.size() < kLayerOverhead) {
    return false;
  }
  plaintext.resize(sealed.size() - kLayerOverhead);
  Bytes tag(sealed.end() - static_cast<std::ptrdiff_t>(kTagSize), sealed.end());
  const std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree> ctx(EVP_CIPHER_CTX_new());
  int written = 0;
  EXPECT_EQ(EVP_DecryptInit_ex2(ctx.get(), cipher, key.data(), sealed.data(), nullptr), 1);
  EXPECT_EQ(EVP_DecryptUpdate(ctx.get(), nullptr, &written, aad.data(), static_cast<int>(aad.size())), 1);
  EXPECT_EQ(EVP_DecryptUpdate(ctx.get(), plaintext.data(), &written, sealed.subspan(kNonceSize).data(),
                              static_cast<int>(plaintext.size())),
            1);
  EXPECT_EQ(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kTagSize), tag.data()), 1);
  return EVP_DecryptFinal_ex(ctx.get(), plaintext.data(), &written) == 1;
}

Bytes sealed_by(const VaultKeys& keys, ByteView plaintext, ByteView aad) {
  Bytes out;
  keys.seal(plaintext, aad, out);
  return out;
}

const ByteView kAad = as_bytes("TGVB aad");

TEST(Cascade, OuterLayerIsChaCha20Poly1305AndInnerIsAes256Gcm) {
  const Bytes plaintext = testing::random_bytes(3000, 11);
  const Bytes sealed = sealed_by(test_keys(kPassphrase, kSaltByte), plaintext, kAad);
  Bytes inner;
  ASSERT_TRUE(open_layer(EVP_chacha20_poly1305(), chacha_key(), sealed, kAad, inner));
  ASSERT_EQ(inner.size(), plaintext.size() + kLayerOverhead);
  Bytes opened;
  ASSERT_TRUE(open_layer(EVP_aes_256_gcm(), aes_key(), inner, kAad, opened));
  EXPECT_EQ(opened, plaintext);
}

TEST(Cascade, OpensWhatTheIndependentImplementationSealed) {
  const Bytes plaintext = testing::random_bytes(3000, 12);
  const Bytes inner = seal_layer(EVP_aes_256_gcm(), aes_key(), plaintext, kAad);
  const Bytes sealed = seal_layer(EVP_chacha20_poly1305(), chacha_key(), inner, kAad);
  Bytes opened;
  ASSERT_TRUE(test_keys(kPassphrase, kSaltByte).open(sealed, kAad, opened));
  EXPECT_EQ(opened, plaintext);
}

TEST(Cascade, MatchesTheIndependentImplementationOnEmptyInputAndAad) {
  const VaultKeys keys = test_keys(kPassphrase, kSaltByte);
  const Bytes sealed = sealed_by(keys, {}, {});
  ASSERT_EQ(sealed.size(), kSealOverhead);
  Bytes inner;
  ASSERT_TRUE(open_layer(EVP_chacha20_poly1305(), chacha_key(), sealed, {}, inner));
  Bytes opened{1};
  ASSERT_TRUE(open_layer(EVP_aes_256_gcm(), aes_key(), inner, {}, opened));
  EXPECT_TRUE(opened.empty());

  const Bytes theirs =
      seal_layer(EVP_chacha20_poly1305(), chacha_key(), seal_layer(EVP_aes_256_gcm(), aes_key(), {}, {}), {});
  opened = {1};
  ASSERT_TRUE(keys.open(theirs, {}, opened));
  EXPECT_TRUE(opened.empty());
}

TEST(Cascade, TheTwoLayersUseDifferentKeys) {
  EXPECT_NE(aes_key(), chacha_key());
}

TEST(Cascade, PeelingTheOuterLayerRevealsNoPlaintext) {
  // Zeros make any keystream reuse or a missing inner layer visible as plaintext.
  const Bytes plaintext(4096, 0);
  const Bytes sealed = sealed_by(test_keys(kPassphrase, kSaltByte), plaintext, kAad);
  Bytes inner;
  ASSERT_TRUE(open_layer(EVP_chacha20_poly1305(), chacha_key(), sealed, kAad, inner));
  const ByteView body = ByteView(inner).subspan(kNonceSize, plaintext.size());
  EXPECT_NE(Bytes(body.begin(), body.end()), plaintext);
}

TEST(Cascade, TheInnerLayerStillAuthenticatesWhenTheOuterKeyLeaks) {
  const Bytes sealed = sealed_by(test_keys(kPassphrase, kSaltByte), testing::random_bytes(500, 13), kAad);
  Bytes inner;
  ASSERT_TRUE(open_layer(EVP_chacha20_poly1305(), chacha_key(), sealed, kAad, inner));
  inner.at(kNonceSize + 10) ^= 0x01U;
  const Bytes forged = seal_layer(EVP_chacha20_poly1305(), chacha_key(), inner, kAad);
  Bytes opened;
  EXPECT_FALSE(test_keys(kPassphrase, kSaltByte).open(forged, kAad, opened));
}

TEST(Cascade, TheOuterLayerStillAuthenticatesWhenTheInnerKeyLeaks) {
  const Bytes forged_inner = seal_layer(EVP_aes_256_gcm(), aes_key(), as_bytes("forged"), kAad);
  Bytes sealed(kNonceSize, 0);
  sealed.insert(sealed.end(), forged_inner.begin(), forged_inner.end());
  sealed.resize(sealed.size() + kTagSize);
  Bytes opened;
  EXPECT_FALSE(test_keys(kPassphrase, kSaltByte).open(sealed, kAad, opened));
}

TEST(Cascade, RejectsASingleAesGcmLayer) {
  const Bytes single = seal_layer(EVP_aes_256_gcm(), aes_key(), testing::random_bytes(500, 14), kAad);
  Bytes opened;
  EXPECT_FALSE(test_keys(kPassphrase, kSaltByte).open(single, kAad, opened));
}

TEST(Cascade, BothLayersAuthenticateTheAad) {
  const Bytes plaintext = testing::random_bytes(500, 15);
  const Bytes sealed = sealed_by(test_keys(kPassphrase, kSaltByte), plaintext, kAad);
  Bytes inner;
  ASSERT_TRUE(open_layer(EVP_chacha20_poly1305(), chacha_key(), sealed, kAad, inner));
  Bytes opened;
  EXPECT_FALSE(open_layer(EVP_aes_256_gcm(), aes_key(), inner, as_bytes("other aad"), opened));
  EXPECT_TRUE(open_layer(EVP_aes_256_gcm(), aes_key(), inner, kAad, opened));
}

}  // namespace
}  // namespace tgvault
