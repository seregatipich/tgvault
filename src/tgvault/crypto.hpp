#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <tgvault/bytes.hpp>

namespace tgvault {

inline constexpr std::size_t kKeySize = 32;
inline constexpr std::size_t kNonceSize = 12;
inline constexpr std::size_t kTagSize = 16;
/// Bytes one AEAD layer adds to its input: the nonce in front, the tag behind.
inline constexpr std::size_t kLayerOverhead = kNonceSize + kTagSize;
/// Bytes VaultKeys::seal() adds to a plaintext: two AEAD layers.
inline constexpr std::size_t kSealOverhead = 2 * kLayerOverhead;
inline constexpr std::size_t kSaltSize = 16;
inline constexpr std::size_t kChunkIdSize = 32;

using Salt = std::array<std::uint8_t, kSaltSize>;
/// Keyed hash of a chunk's plaintext; equal content has an equal id inside one vault only.
using ChunkId = std::array<std::uint8_t, kChunkIdSize>;
/// Random values of the content-defined chunker's gear hash.
using GearTable = std::array<std::uint64_t, 256>;

/// Hash for unordered containers keyed by ChunkId. Ids are uniformly random, so their first
/// eight bytes are already a good hash.
struct ChunkIdHash {
  std::size_t operator()(const ChunkId& id) const noexcept;
};

/// Fills `out` from the operating system's CSPRNG (through OpenSSL).
void random_bytes(MutableByteView out);

/// A 256-bit key that is wiped from memory when destroyed.
class SecretKey {
 public:
  SecretKey() = default;
  SecretKey(const SecretKey&) = default;
  SecretKey(SecretKey&&) = default;
  SecretKey& operator=(const SecretKey&) = default;
  SecretKey& operator=(SecretKey&&) = default;
  ~SecretKey();

  [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes_.data(); }
  [[nodiscard]] std::uint8_t* data() noexcept { return bytes_.data(); }

 private:
  std::array<std::uint8_t, kKeySize> bytes_{};
};

/// All keys of one vault, derived from its passphrase.
///
/// scrypt(passphrase, salt, N = 2^log_n, r = 8, p = 1) gives a master key; HKDF-SHA256 expands it
/// into an AES-256-GCM key, a ChaCha20-Poly1305 key, an HMAC-SHA256 key for chunk ids and the
/// chunker's gear table. Keying the chunker keeps chunk boundaries, and so chunk sizes, from
/// fingerprinting known content.
///
/// Sealing is a cascade of two AEADs under independent keys and nonces, both over the same AAD:
///
///   sealed = nonce2 | ChaCha20-Poly1305(nonce1 | AES-256-GCM(plaintext) | tag1) | tag2
///
/// The ciphers share no design (AES rounds against ARX, GHASH against Poly1305), so a break of
/// either one alone, or a leak of one of the two keys, still leaves the data confidential and
/// authenticated. Both layers XOR a keystream, so they commute, and a cascade of commuting
/// ciphers is at least as strong as its strongest one (Maurer and Massey, J. Cryptology, 1993).
/// The cascade does not help against a weak passphrase: both keys come from it.
/// The object is immutable and safe to share between threads.
class VaultKeys {
 public:
  static constexpr std::uint8_t kDefaultLogN = 17;  ///< 128 MiB and about 0.3 s per derivation.
  static constexpr std::uint8_t kMinLogN = 10;
  /// The cost comes from a root's clear header, so a document pinned in the chat could demand
  /// any work before the passphrase check fails; it is capped at the default.
  static constexpr std::uint8_t kMaxLogN = kDefaultLogN;

  /// Derives the keys. Throws VaultError for an empty passphrase or a `log_n` out of range.
  VaultKeys(std::string_view passphrase, const Salt& salt, std::uint8_t log_n);

  /// Derives keys with a fresh random salt, for a new vault.
  static VaultKeys generate(std::string_view passphrase, std::uint8_t log_n = kDefaultLogN);

  [[nodiscard]] const Salt& salt() const noexcept { return salt_; }
  [[nodiscard]] std::uint8_t log_n() const noexcept { return log_n_; }
  [[nodiscard]] const GearTable& gear() const noexcept { return gear_; }

  /// HMAC-SHA256 of `plaintext` under the id key.
  [[nodiscard]] ChunkId chunk_id(ByteView plaintext) const;

  /// Appends the two-layer cascade of `plaintext` to `out` (kSealOverhead bytes longer than
  /// `plaintext`), with a random 96-bit nonce per layer; both layers authenticate `aad`.
  void seal(ByteView plaintext, ByteView aad, Bytes& out) const;

  /// Authenticates and decrypts both layers of what seal() wrote into `plaintext` (resized to fit).
  /// @return false when the data is too short or either layer fails authentication; `plaintext` is then
  ///         unspecified and must not be used.
  [[nodiscard]] bool open(ByteView sealed, ByteView aad, Bytes& plaintext) const;

 private:
  Salt salt_{};
  std::uint8_t log_n_;
  SecretKey aes_;
  SecretKey chacha_;
  SecretKey id_;
  GearTable gear_{};
};

}  // namespace tgvault
