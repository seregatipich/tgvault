#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/pacer.hpp>
#include <tgvault/transport.hpp>

namespace tgvault {

/// api.telegram.org serves getFile downloads up to 20 MiB (MAX_DOWNLOAD_FILE_SIZE = 20 << 20),
/// although it accepts 50 MB uploads.
inline constexpr std::uint64_t kCloudDocumentLimit = std::uint64_t{20} << 20U;
/// A Bot API server started with --local accepts and serves documents up to 2000 MB.
inline constexpr std::uint64_t kLocalDocumentLimit = std::uint64_t{2000} * 1000 * 1000;

/// How to reach the Bot API and the vault's chat.
struct BotApiConfig {
  std::string api_url = "https://api.telegram.org";  ///< Without a trailing slash.
  std::string token;
  std::string chat_id;      ///< Numeric id or @channelusername.
  bool local_mode = false;  ///< The server runs with --local: big files, absolute file paths.
  std::string server_dir;   ///< With local_dir: where the server's --dir is mounted here.
  std::string local_dir;
  double send_rate = 1.0;                         ///< Messages per second to the chat; 0 disables pacing.
  int attempts = 6;                               ///< Tries per request, including the first.
  std::chrono::milliseconds first_backoff{1000};  ///< Doubles per retry, up to 16 s.
};

/// A chat seen in the bot's recent updates.
struct ChatSummary {
  std::int64_t id = 0;
  std::string type;
  std::string name;
};

class BotApi;

/// Transport over the Telegram Bot API (api.telegram.org or a local Bot API server).
///
/// Network errors, HTTP 5xx and 429 are retried with exponential backoff (429 waits the
/// requested retry_after and pauses every sender). Messages to the chat go through a Pacer.
/// Retrying an upload whose answer was lost can leave a duplicate document in the chat; the
/// catalog never references it.
class TelegramTransport final : public Transport {
 public:
  explicit TelegramTransport(BotApiConfig config);
  TelegramTransport(const TelegramTransport&) = delete;
  TelegramTransport(TelegramTransport&&) = delete;
  TelegramTransport& operator=(const TelegramTransport&) = delete;
  TelegramTransport& operator=(TelegramTransport&&) = delete;
  ~TelegramTransport() override;

  [[nodiscard]] std::uint64_t document_limit() const override;
  Document send_document(std::string_view file_name, ByteView data, std::string_view caption,
                         std::stop_token stop) override;
  Document replace_document(std::int64_t message_id, std::string_view file_name, ByteView data,
                            std::string_view caption, std::stop_token stop) override;
  std::optional<Document> pinned_document(std::stop_token stop) override;
  void pin(std::int64_t message_id, std::stop_token stop) override;
  bool delete_messages(std::span<const std::int64_t> message_ids, std::stop_token stop) override;
  Bytes fetch(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
              std::stop_token stop) override;

  /// The bot's @username (getMe).
  std::string bot_username(std::stop_token stop);
  /// Chats found in the bot's pending updates (getUpdates), in order of appearance.
  std::vector<ChatSummary> recent_chats(std::stop_token stop);

 private:
  BotApiConfig config_;
  std::unique_ptr<BotApi> api_;
  Pacer pacer_;
};

}  // namespace tgvault
