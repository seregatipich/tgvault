#include <algorithm>
#include <fcntl.h>
#include <optional>

#include <tgvault/bot_api.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>

namespace tgvault {

namespace {

using nlohmann::json;

constexpr std::chrono::seconds kBaseTimeout{120};
/// Throughput assumed when sizing a transfer's timeout; slower links time out and retry.
constexpr std::uint64_t kMinThroughput = std::uint64_t{128} << 10U;
constexpr std::chrono::milliseconds kMaxBackoff{16000};
constexpr std::int64_t kMaxRetryAfterSeconds = 600;
constexpr long kHttpOk = 200;
constexpr long kHttpPartial = 206;
constexpr long kHttpNotFound = 404;
constexpr long kHttpTooManyRequests = 429;
constexpr long kHttpServerError = 500;
constexpr const char* kNotBotApi = "the Bot API server sent an answer that is not Bot API JSON; check TGVAULT_API_URL";

std::chrono::seconds transfer_timeout(std::uint64_t bytes) {
  return kBaseTimeout + std::chrono::seconds(static_cast<std::int64_t>(bytes / kMinThroughput));
}

/// One interpreted answer: the result, or why another attempt is worth it.
struct Answer {
  std::optional<json> result;
  std::optional<std::chrono::milliseconds> retry_after;
  std::string problem;
};

Answer interpret(std::string_view method, const HttpReply& reply) {
  json body = json::parse(reply.body, nullptr, false);
  if (body.is_discarded() || !body.is_object() || !body.contains("ok") || !body["ok"].is_boolean()) {
    if (reply.status >= kHttpServerError) {
      return {std::nullopt, std::nullopt, "HTTP " + std::to_string(reply.status) + " without a Bot API answer"};
    }
    throw VaultError(kNotBotApi);
  }
  if (body["ok"].get<bool>()) {
    if (!body.contains("result")) {
      throw VaultError(kNotBotApi);
    }
    return {std::move(body["result"]), std::nullopt, {}};
  }
  const std::int64_t code = fields::optional_integer(body, "error_code").value_or(reply.status);
  const std::string description = fields::optional_text(body, "description").value_or("error " + std::to_string(code));
  if (code == kHttpTooManyRequests) {
    std::int64_t seconds = 1;
    if (body.contains("parameters") && body["parameters"].is_object()) {
      seconds = std::max<std::int64_t>(1, fields::optional_integer(body["parameters"], "retry_after").value_or(1));
    }
    if (seconds > kMaxRetryAfterSeconds) {
      throw TelegramError(static_cast<int>(code), "Telegram asked to wait " + std::to_string(seconds) +
                                                      " s before more requests (flood control); try again later");
    }
    return {std::nullopt, std::chrono::seconds(seconds), "flood control: " + description};
  }
  if (code >= kHttpServerError) {
    return {std::nullopt, std::nullopt, description};
  }
  throw TelegramError(static_cast<int>(code), "Telegram refused " + std::string(method) + ": " + description);
}

/// Checks the Content-Range of a 206 answer: "bytes FIRST-LAST/TOTAL".
bool range_matches(const std::string& header, std::uint64_t first, std::uint64_t last) {
  const std::string expected = "bytes " + std::to_string(first) + "-" + std::to_string(last) + "/";
  return header.starts_with(expected);
}

}  // namespace

namespace fields {

std::optional<std::string> optional_text(const json& object, std::string_view key) {
  const auto it = object.find(key);
  if (it == object.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

std::optional<std::int64_t> optional_integer(const json& object, std::string_view key) {
  const auto it = object.find(key);
  if (it == object.end() || !it->is_number_integer()) {
    return std::nullopt;
  }
  return it->get<std::int64_t>();
}

std::string text(const json& object, std::string_view key) {
  std::optional<std::string> value = object.is_object() ? optional_text(object, key) : std::nullopt;
  if (!value) {
    throw VaultError("unexpected Bot API answer: no " + std::string(key));
  }
  return std::move(*value);
}

std::int64_t integer(const json& object, std::string_view key) {
  const std::optional<std::int64_t> value = object.is_object() ? optional_integer(object, key) : std::nullopt;
  if (!value) {
    throw VaultError("unexpected Bot API answer: no " + std::string(key));
  }
  return *value;
}

}  // namespace fields

json BotApi::call(std::string_view method, std::span<const HttpField> fields, const HttpFile* file,
                  std::stop_token stop, Pacer* pacer) {
  const std::string url = config_.api_url + "/bot" + config_.token + "/" + std::string(method);
  const std::chrono::seconds timeout = transfer_timeout(file == nullptr ? 0 : file->data.size());
  std::string problem;
  for (int attempt = 1;; ++attempt) {
    if (pacer != nullptr) {
      pacer->acquire(stop);
    }
    std::chrono::milliseconds wait = backoff(attempt);
    try {
      Answer answer = interpret(method, http::post_form(url, fields, file, timeout, stop));
      if (answer.result) {
        return std::move(*answer.result);
      }
      problem = std::move(answer.problem);
      if (answer.retry_after) {
        wait = *answer.retry_after;
        if (pacer != nullptr) {
          pacer->hold(wait);
        }
      }
    } catch (const NetworkError& error) {
      problem = error.what();
    }
    if (attempt >= config_.attempts) {
      throw VaultError(std::string(method) + " failed after " + std::to_string(attempt) + " attempts: " + problem);
    }
    sleep_for(wait, stop);
  }
}

Bytes BotApi::download(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
                       std::stop_token stop) {
  if (offset > size || length > size - offset) {
    throw IntegrityError("the catalog points past the end of a document");
  }
  const std::array<HttpField, 1> request{HttpField{"file_id", std::string(file_id)}};
  std::string problem;
  for (int attempt = 1;; ++attempt) {
    const std::string path = fields::text(call("getFile", request, nullptr, stop), "file_path");
    if (config_.local_mode) {
      return read_local(path, offset, length);
    }
    try {
      return download_once(path, size, offset, length, stop);
    } catch (const NetworkError& error) {
      problem = error.what();
    }
    if (attempt >= config_.attempts) {
      throw VaultError("downloading a document failed after " + std::to_string(attempt) + " attempts: " + problem);
    }
    sleep_for(backoff(attempt), stop);
  }
}

Bytes BotApi::download_once(const std::string& file_path, std::uint64_t size, std::uint64_t offset,
                            std::uint64_t length, std::stop_token stop) const {
  const std::string url = config_.api_url + "/file/bot" + config_.token + "/" + file_path;
  const bool whole = offset == 0 && length == size;
  std::optional<std::pair<std::uint64_t, std::uint64_t>> range;
  if (!whole && length > 0) {
    range.emplace(offset, offset + length - 1);
  }
  HttpDownload got = http::get(url, range, size, transfer_timeout(length), stop);
  if (got.status == kHttpPartial && range) {
    if (!range_matches(got.content_range, range->first, range->second) || got.body.size() != length) {
      throw IntegrityError("the Bot API server answered a range request with other bytes");
    }
    return std::move(got.body);
  }
  if (got.status == kHttpOk) {
    if (got.body.size() != size) {
      throw NetworkError("a download ended after " + std::to_string(got.body.size()) + " of " + std::to_string(size) +
                         " bytes");
    }
    if (whole) {
      return std::move(got.body);
    }
    const auto first = got.body.begin() + static_cast<std::ptrdiff_t>(offset);
    return {first, first + static_cast<std::ptrdiff_t>(length)};
  }
  if (got.status >= kHttpServerError || got.status == kHttpNotFound || got.status == kHttpTooManyRequests) {
    throw NetworkError("a download failed with HTTP " + std::to_string(got.status));
  }
  throw VaultError("a download failed with HTTP " + std::to_string(got.status));
}

Bytes BotApi::read_local(const std::string& file_path, std::uint64_t offset, std::uint64_t length) const {
  std::string local = file_path;
  const std::string& server = config_.server_dir;
  if (!server.empty() && file_path.starts_with(server) &&
      (file_path.size() == server.size() || file_path[server.size()] == '/' || server.ends_with('/'))) {
    local = config_.local_dir + file_path.substr(server.size());
  }
  const UniqueFd fd(::open(local.c_str(), O_RDONLY | O_CLOEXEC));  // NOLINT(*-vararg)
  if (!fd.valid()) {
    throw VaultError(errno_message("cannot open " + local + ", a file of the local Bot API server") +
                     " (if its --dir is mounted elsewhere here, set TGVAULT_LOCAL_FILES_MAP)");
  }
  Bytes out(static_cast<std::size_t>(length));
  if (!read_exact_at(fd.get(), out, offset, local)) {
    throw IntegrityError(local + " is shorter than the catalog says");
  }
  return out;
}

std::chrono::milliseconds BotApi::backoff(int attempt) const {
  const int doublings = std::min(attempt - 1, 4);
  return std::min(config_.first_backoff * (1 << doublings), kMaxBackoff);
}

}  // namespace tgvault
