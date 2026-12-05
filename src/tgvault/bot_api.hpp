#pragma once

// Internal header: the JSON-level Bot API client behind TelegramTransport.

#include <cstdint>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include <tgvault/bytes.hpp>
#include <tgvault/http.hpp>
#include <tgvault/pacer.hpp>
#include <tgvault/telegram.hpp>

namespace tgvault {

/// Typed access to fields of Bot API JSON objects.
namespace fields {
std::optional<std::string> optional_text(const nlohmann::json& object, std::string_view key);
std::optional<std::int64_t> optional_integer(const nlohmann::json& object, std::string_view key);
/// A required field; throws VaultError("unexpected Bot API answer: ...") when it is missing.
std::string text(const nlohmann::json& object, std::string_view key);
/// A required field; throws VaultError("unexpected Bot API answer: ...") when it is missing.
std::int64_t integer(const nlohmann::json& object, std::string_view key);
}  // namespace fields

/// Calls Bot API methods and downloads files, with Telegram's error model and retries.
class BotApi {
 public:
  explicit BotApi(BotApiConfig config) : config_(std::move(config)) {}

  /// Calls `method` and returns its "result". Pacer, when given, is acquired before every
  /// attempt and held on 429. Throws TelegramError for a refusal, VaultError when the retries
  /// run out or the answer is not Bot API JSON, CancelledError when stopped.
  nlohmann::json call(std::string_view method, std::span<const HttpField> fields, const HttpFile* file,
                      std::stop_token stop, Pacer* pacer = nullptr);

  /// Bytes [offset, offset + length) of the file `file_id` of `size` bytes: getFile, then an
  /// HTTP Range download, or a direct read of the server's file in local mode.
  Bytes download(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
                 std::stop_token stop);

 private:
  [[nodiscard]] Bytes download_once(const std::string& file_path, std::uint64_t size, std::uint64_t offset,
                                    std::uint64_t length, std::stop_token stop) const;
  [[nodiscard]] Bytes read_local(const std::string& file_path, std::uint64_t offset, std::uint64_t length) const;
  [[nodiscard]] std::chrono::milliseconds backoff(int attempt) const;

  BotApiConfig config_;
};

}  // namespace tgvault
