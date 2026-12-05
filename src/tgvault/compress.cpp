#include <memory>

#include <zstd.h>

#include <tgvault/compress.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::size_t kMinSavingShift = 5;  // keep compressed data only if it saves >= 1/32

struct CCtxFree {
  void operator()(ZSTD_CCtx* ctx) const noexcept { ZSTD_freeCCtx(ctx); }
};
struct DCtxFree {
  void operator()(ZSTD_DCtx* ctx) const noexcept { ZSTD_freeDCtx(ctx); }
};

/// zstd contexts are expensive to create and not thread-safe, so every thread keeps its own.
ZSTD_CCtx& compression_context() {
  thread_local const std::unique_ptr<ZSTD_CCtx, CCtxFree> ctx(ZSTD_createCCtx());
  if (!ctx) {
    throw VaultError("zstd could not allocate a compression context");
  }
  return *ctx;
}

ZSTD_DCtx& decompression_context() {
  thread_local const std::unique_ptr<ZSTD_DCtx, DCtxFree> ctx(ZSTD_createDCtx());
  if (!ctx) {
    throw VaultError("zstd could not allocate a decompression context");
  }
  return *ctx;
}

}  // namespace

bool compress(ByteView input, int level, Bytes& out) {
  const std::size_t budget = input.size() - (input.size() >> kMinSavingShift);
  if (budget == 0) {
    return false;
  }
  out.resize(ZSTD_compressBound(input.size()));
  const std::size_t size =
      ZSTD_compressCCtx(&compression_context(), out.data(), out.size(), input.data(), input.size(), level);
  if (ZSTD_isError(size) != 0U) {
    throw VaultError(std::string("zstd compression failed: ") + ZSTD_getErrorName(size));
  }
  if (size >= budget) {
    return false;
  }
  out.resize(size);
  return true;
}

void decompress(ByteView input, std::size_t expected_size, Bytes& out) {
  out.resize(expected_size);
  const std::size_t size =
      ZSTD_decompressDCtx(&decompression_context(), out.data(), out.size(), input.data(), input.size());
  if (ZSTD_isError(size) != 0U || size != expected_size) {
    throw IntegrityError("a compressed chunk is damaged");
  }
}

}  // namespace tgvault
