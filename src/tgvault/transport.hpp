#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

#include <tgvault/bytes.hpp>

namespace tgvault {

/// A document message in the vault's chat.
struct Document {
  std::int64_t message_id = 0;
  std::string file_id;  ///< Valid for this bot only.
  std::string file_unique_id;
  std::uint64_t size = 0;
  std::string file_name;  ///< Empty when the message has no document.
};

/// What a vault needs from its chat. Implementations must be safe to call from several threads
/// at once, retry transient failures themselves, and throw VaultError (CancelledError once
/// `stop` is requested) for everything else.
class Transport {
 public:
  Transport() = default;
  Transport(const Transport&) = delete;
  Transport(Transport&&) = delete;
  Transport& operator=(const Transport&) = delete;
  Transport& operator=(Transport&&) = delete;
  virtual ~Transport() = default;

  /// Largest document this transport can upload and also download back.
  [[nodiscard]] virtual std::uint64_t document_limit() const = 0;

  /// Sends `data` as a new document message, silently.
  virtual Document send_document(std::string_view file_name, ByteView data, std::string_view caption,
                                 std::stop_token stop) = 0;

  /// Replaces the document of the bot's own message `message_id` (editMessageMedia).
  virtual Document replace_document(std::int64_t message_id, std::string_view file_name, ByteView data,
                                    std::string_view caption, std::stop_token stop) = 0;

  /// The chat's pinned message, if any; its `file_name` is empty when it holds no document.
  virtual std::optional<Document> pinned_document(std::stop_token stop) = 0;

  /// Pins a message silently.
  virtual void pin(std::int64_t message_id, std::stop_token stop) = 0;

  /// Deletes messages, best effort.
  /// @return false when Telegram refused some of them (bots cannot delete messages older than 48 hours).
  virtual bool delete_messages(std::span<const std::int64_t> message_ids, std::stop_token stop) = 0;

  /// Bytes [offset, offset + length) of the document `file_id` of `size` bytes.
  virtual Bytes fetch(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
                      std::stop_token stop) = 0;
};

}  // namespace tgvault
