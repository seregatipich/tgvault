#include <climits>
#include <cstring>
#include <memory>
#include <string>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <tgvault/crypto.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::uint64_t kScryptR = 8;
constexpr std::uint64_t kScryptP = 1;
constexpr std::size_t kScryptBlockBytes = 128;
constexpr std::string_view kAesInfo = "tgvault/3 aes-256-gcm";
constexpr std::string_view kChachaInfo = "tgvault/3 chacha20-poly1305";
constexpr std::string_view kIdInfo = "tgvault/3 id";
constexpr std::string_view kGearInfo = "tgvault/3 gear";

struct CipherCtxFree {
  void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxFree>;

struct KdfFree {
  void operator()(EVP_KDF* kdf) const noexcept { EVP_KDF_free(kdf); }
};
struct KdfCtxFree {
  void operator()(EVP_KDF_CTX* ctx) const noexcept { EVP_KDF_CTX_free(ctx); }
};

[[noreturn]] void openssl_failure(std::string_view what) {
  throw VaultError("OpenSSL failed to " + std::string(what));
}

int int_size(std::size_t size) {
  if (size > static_cast<std::size_t>(INT_MAX)) {
    throw VaultError("a buffer is too large to encrypt at once");
  }
  return static_cast<int>(size);
}

/// HKDF-Expand (RFC 5869) with SHA-256: the master key is already uniform (scrypt output).
void hkdf_expand(const SecretKey& master, std::string_view info, MutableByteView out) {
  const std::unique_ptr<EVP_KDF, KdfFree> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
  if (!kdf) {
    openssl_failure("load HKDF");
  }
  const std::unique_ptr<EVP_KDF_CTX, KdfCtxFree> ctx(EVP_KDF_CTX_new(kdf.get()));
  if (!ctx) {
    openssl_failure("create an HKDF context");
  }
  int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
  std::string digest = "SHA256";
  std::string info_copy(info);
  std::array<OSSL_PARAM, 5> params{
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest.data(), 0),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                        const_cast<std::uint8_t*>(master.data()),  // NOLINT(*-const-cast)
                                        kKeySize),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info_copy.data(), info_copy.size()),
      OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
      OSSL_PARAM_construct_end(),
  };
  if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params.data()) != 1) {
    openssl_failure("expand a key with HKDF");
  }
}

/// Writes nonce | cipher(plaintext, aad) | tag into `sealed`, which must be exactly
/// kLayerOverhead bytes longer than `plaintext`. `plaintext` may be the body part of `sealed`
/// itself (sealed[kNonceSize, size - kTagSize)): the AEAD ciphers OpenSSL has encrypt in place.
void seal_layer(const EVP_CIPHER* cipher, const SecretKey& key, ByteView plaintext, ByteView aad,
                MutableByteView sealed) {
  random_bytes(sealed.first(kNonceSize));
  const CipherCtx ctx(EVP_CIPHER_CTX_new());
  int written = 0;
  if (!ctx || EVP_EncryptInit_ex2(ctx.get(), cipher, key.data(), sealed.data(), nullptr) != 1 ||
      (!aad.empty() && EVP_EncryptUpdate(ctx.get(), nullptr, &written, aad.data(), int_size(aad.size())) != 1)) {
    openssl_failure("start encrypting");
  }
  const MutableByteView body = sealed.subspan(kNonceSize, plaintext.size());
  if (!plaintext.empty() &&
      EVP_EncryptUpdate(ctx.get(), body.data(), &written, plaintext.data(), int_size(plaintext.size())) != 1) {
    openssl_failure("encrypt");
  }
  int tail = 0;
  if (EVP_EncryptFinal_ex(ctx.get(), body.data() + plaintext.size(), &tail) != 1 ||  // NOLINT(*-pointer-arithmetic)
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kTagSize), sealed.last(kTagSize).data()) !=
          1) {
    openssl_failure("finish encrypting");
  }
}

/// Authenticates and decrypts what seal_layer() wrote into `plaintext` (resized to fit).
/// @return false when `sealed` is too short or fails authentication.
bool open_layer(const EVP_CIPHER* cipher, const SecretKey& key, ByteView sealed, ByteView aad, Bytes& plaintext) {
  if (sealed.size() < kLayerOverhead) {
    return false;
  }
  const ByteView nonce = sealed.first(kNonceSize);
  const ByteView body = sealed.subspan(kNonceSize, sealed.size() - kLayerOverhead);
  const ByteView tag = sealed.last(kTagSize);
  plaintext.resize(body.size());
  const CipherCtx ctx(EVP_CIPHER_CTX_new());
  int written = 0;
  if (!ctx || EVP_DecryptInit_ex2(ctx.get(), cipher, key.data(), nonce.data(), nullptr) != 1 ||
      (!aad.empty() && EVP_DecryptUpdate(ctx.get(), nullptr, &written, aad.data(), int_size(aad.size())) != 1)) {
    openssl_failure("start decrypting");
  }
  if (!body.empty() &&
      EVP_DecryptUpdate(ctx.get(), plaintext.data(), &written, body.data(), int_size(body.size())) != 1) {
    openssl_failure("decrypt");
  }
  std::array<std::uint8_t, kTagSize> expected{};
  std::copy(tag.begin(), tag.end(), expected.begin());
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kTagSize), expected.data()) != 1) {
    openssl_failure("set the authentication tag");
  }
  int tail = 0;
  // Both ciphers write nothing in the final step; it only checks the tag.
  return EVP_DecryptFinal_ex(ctx.get(), MutableByteView(plaintext).subspan(plaintext.size()).data(), &tail) == 1;
}

}  // namespace

std::size_t ChunkIdHash::operator()(const ChunkId& id) const noexcept {
  std::size_t value = 0;
  std::memcpy(&value, id.data(), sizeof(value));
  return value;
}

void random_bytes(MutableByteView out) {
  if (!out.empty() && RAND_bytes(out.data(), int_size(out.size())) != 1) {
    openssl_failure("generate random bytes");
  }
}

SecretKey::~SecretKey() {
  OPENSSL_cleanse(bytes_.data(), bytes_.size());
}

VaultKeys::VaultKeys(std::string_view passphrase, const Salt& salt, std::uint8_t log_n) : salt_(salt), log_n_(log_n) {
  if (passphrase.empty()) {
    throw VaultError("the passphrase must not be empty");
  }
  if (log_n < kMinLogN || log_n > kMaxLogN) {
    throw VaultError("the scrypt cost log2(N) must be between " + std::to_string(kMinLogN) + " and " +
                     std::to_string(kMaxLogN));
  }
  const std::uint64_t n = std::uint64_t{1} << log_n;
  const std::uint64_t max_memory = kScryptBlockBytes * kScryptR * (n + kScryptP + 2);
  SecretKey master;
  if (EVP_PBE_scrypt(passphrase.data(), passphrase.size(), salt.data(), salt.size(), n, kScryptR, kScryptP, max_memory,
                     master.data(), kKeySize) != 1) {
    openssl_failure("derive the key with scrypt");
  }
  hkdf_expand(master, kAesInfo, MutableByteView(aes_.data(), kKeySize));
  hkdf_expand(master, kChachaInfo, MutableByteView(chacha_.data(), kKeySize));
  hkdf_expand(master, kIdInfo, MutableByteView(id_.data(), kKeySize));
  std::array<std::uint8_t, sizeof(GearTable)> gear_bytes{};
  hkdf_expand(master, kGearInfo, gear_bytes);
  for (std::size_t i = 0; i < gear_.size(); ++i) {
    std::uint64_t value = 0;
    for (std::size_t b = 0; b < sizeof(std::uint64_t); ++b) {
      value |= static_cast<std::uint64_t>(gear_bytes.at(i * sizeof(std::uint64_t) + b)) << (8 * b);
    }
    gear_.at(i) = value;
  }
}

VaultKeys VaultKeys::generate(std::string_view passphrase, std::uint8_t log_n) {
  Salt salt{};
  random_bytes(salt);
  return {passphrase, salt, log_n};
}

ChunkId VaultKeys::chunk_id(ByteView plaintext) const {
  ChunkId id{};
  unsigned int size = 0;
  if (HMAC(EVP_sha256(), id_.data(), static_cast<int>(kKeySize), plaintext.data(), plaintext.size(), id.data(),
           &size) == nullptr ||
      size != id.size()) {
    openssl_failure("compute HMAC-SHA256");
  }
  return id;
}

void VaultKeys::seal(ByteView plaintext, ByteView aad, Bytes& out) const {
  const std::size_t start = out.size();
  out.resize(start + kSealOverhead + plaintext.size());
  const MutableByteView sealed = MutableByteView(out).subspan(start);
  const MutableByteView inner = sealed.subspan(kNonceSize, kLayerOverhead + plaintext.size());
  seal_layer(EVP_aes_256_gcm(), aes_, plaintext, aad, inner);
  // `inner` is exactly the body of the outer layer, so it is encrypted in place.
  seal_layer(EVP_chacha20_poly1305(), chacha_, inner, aad, sealed);
}

bool VaultKeys::open(ByteView sealed, ByteView aad, Bytes& plaintext) const {
  if (sealed.size() < kSealOverhead) {
    return false;
  }
  Bytes inner;
  return open_layer(EVP_chacha20_poly1305(), chacha_, sealed, aad, inner) &&
         open_layer(EVP_aes_256_gcm(), aes_, inner, aad, plaintext);
}

}  // namespace tgvault
