#include <algorithm>
#include <array>
#include <unordered_set>
#include <vector>

#include <tgvault/bot_api.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/telegram.hpp>

namespace tgvault {

namespace {

using nlohmann::json;

/// Messages that may start back to back before pacing applies.
constexpr double kSendBurst = 3;
constexpr std::size_t kDeleteBatch = 100;
constexpr std::array<std::string_view, 5> kUpdateKinds{"message", "edited_message", "channel_post",
                                                       "edited_channel_post", "my_chat_member"};

Document parse_message(const json& message) {
  Document doc;
  doc.message_id = fields::integer(message, "message_id");
  const auto it = message.find("document");
  if (it != message.end() && it->is_object()) {
    doc.file_id = fields::text(*it, "file_id");
    doc.file_unique_id = fields::text(*it, "file_unique_id");
    doc.size =
        static_cast<std::uint64_t>(std::max<std::int64_t>(0, fields::optional_integer(*it, "file_size").value_or(0)));
    doc.file_name = fields::optional_text(*it, "file_name").value_or("");
  }
  return doc;
}

/// The stored document of a message we just sent, checked against what we uploaded.
Document sent_document(const json& message, std::uint64_t uploaded) {
  Document doc = parse_message(message);
  if (doc.file_id.empty()) {
    throw VaultError("Telegram answered an upload with a message that has no document");
  }
  if (doc.size == 0) {
    doc.size = uploaded;
  }
  if (doc.size != uploaded) {
    throw IntegrityError("Telegram stored " + std::to_string(doc.size) + " bytes of a " + std::to_string(uploaded) +
                         "-byte document");
  }
  return doc;
}

std::string chat_name(const json& chat) {
  if (auto title = fields::optional_text(chat, "title")) {
    return *title;
  }
  if (auto username = fields::optional_text(chat, "username")) {
    return "@" + *username;
  }
  std::string name = fields::optional_text(chat, "first_name").value_or("");
  if (auto last = fields::optional_text(chat, "last_name")) {
    name += " " + *last;
  }
  return name;
}

}  // namespace

TelegramTransport::TelegramTransport(BotApiConfig config)
    : config_(std::move(config)), api_(std::make_unique<BotApi>(config_)), pacer_(config_.send_rate, kSendBurst) {}

TelegramTransport::~TelegramTransport() = default;

std::uint64_t TelegramTransport::document_limit() const {
  return config_.local_mode ? kLocalDocumentLimit : kCloudDocumentLimit;
}

Document TelegramTransport::send_document(std::string_view file_name, ByteView data, std::string_view caption,
                                          std::stop_token stop) {
  if (data.size() > document_limit()) {
    throw VaultError("a document of " + std::to_string(data.size()) + " bytes exceeds this Bot API server's limit");
  }
  std::vector<HttpField> request{
      {"chat_id", config_.chat_id}, {"disable_notification", "true"}, {"disable_content_type_detection", "true"}};
  if (!caption.empty()) {
    request.push_back({"caption", std::string(caption)});
  }
  const HttpFile file{"document", std::string(file_name), data};
  return sent_document(api_->call("sendDocument", request, &file, stop, &pacer_), data.size());
}

Document TelegramTransport::replace_document(std::int64_t message_id, std::string_view file_name, ByteView data,
                                             std::string_view caption, std::stop_token stop) {
  if (data.size() > document_limit()) {
    throw VaultError("a document of " + std::to_string(data.size()) + " bytes exceeds this Bot API server's limit");
  }
  json media = {{"type", "document"}, {"media", "attach://document"}, {"disable_content_type_detection", true}};
  if (!caption.empty()) {
    media["caption"] = std::string(caption);
  }
  const std::vector<HttpField> request{
      {"chat_id", config_.chat_id}, {"message_id", std::to_string(message_id)}, {"media", media.dump()}};
  const HttpFile file{"document", std::string(file_name), data};
  return sent_document(api_->call("editMessageMedia", request, &file, stop, &pacer_), data.size());
}

std::optional<Document> TelegramTransport::pinned_document(std::stop_token stop) {
  const std::array<HttpField, 1> request{HttpField{"chat_id", config_.chat_id}};
  const json chat = api_->call("getChat", request, nullptr, stop);
  const auto it = chat.is_object() ? chat.find("pinned_message") : chat.end();
  if (it == chat.end() || !it->is_object()) {
    return std::nullopt;
  }
  return parse_message(*it);
}

void TelegramTransport::pin(std::int64_t message_id, std::stop_token stop) {
  const std::array<HttpField, 3> request{HttpField{"chat_id", config_.chat_id},
                                         HttpField{"message_id", std::to_string(message_id)},
                                         HttpField{"disable_notification", "true"}};
  api_->call("pinChatMessage", request, nullptr, stop);
}

bool TelegramTransport::delete_messages(std::span<const std::int64_t> message_ids, std::stop_token stop) {
  bool all = true;
  for (std::size_t start = 0; start < message_ids.size(); start += kDeleteBatch) {
    const std::span<const std::int64_t> batch =
        message_ids.subspan(start, std::min(kDeleteBatch, message_ids.size() - start));
    const std::array<HttpField, 2> request{
        HttpField{"chat_id", config_.chat_id},
        HttpField{"message_ids", json(std::vector<std::int64_t>(batch.begin(), batch.end())).dump()}};
    try {
      api_->call("deleteMessages", request, nullptr, stop);
    } catch (const TelegramError&) {
      all = false;
    }
  }
  return all;
}

Bytes TelegramTransport::fetch(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
                               std::stop_token stop) {
  return api_->download(file_id, size, offset, length, stop);
}

std::string TelegramTransport::bot_username(std::stop_token stop) {
  return fields::text(api_->call("getMe", {}, nullptr, stop), "username");
}

std::vector<ChatSummary> TelegramTransport::recent_chats(std::stop_token stop) {
  const std::array<HttpField, 2> request{HttpField{"limit", "100"}, HttpField{"timeout", "0"}};
  const json updates = api_->call("getUpdates", request, nullptr, stop);
  std::vector<ChatSummary> chats;
  std::unordered_set<std::int64_t> seen;
  if (!updates.is_array()) {
    throw VaultError("unexpected Bot API answer to getUpdates");
  }
  for (const json& update : updates) {
    for (const std::string_view kind : kUpdateKinds) {
      const auto event = update.find(kind);
      if (event == update.end() || !event->is_object() || !event->contains("chat")) {
        continue;
      }
      const json& chat = (*event)["chat"];
      const std::int64_t id = fields::integer(chat, "id");
      if (seen.insert(id).second) {
        chats.push_back({id, fields::optional_text(chat, "type").value_or("?"), chat_name(chat)});
      }
    }
  }
  return chats;
}

}  // namespace tgvault
