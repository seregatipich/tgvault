#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <utility>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

/// The request never got a complete HTTP answer: DNS, connect, TLS, reset or timeout.
/// Worth retrying.
class NetworkError : public VaultError {
 public:
  using VaultError::VaultError;
};

/// A text field of a multipart/form-data request.
struct HttpField {
  std::string name;
  std::string value;
};

/// A file part of a multipart/form-data request; `data` is streamed, not copied.
struct HttpFile {
  std::string field;
  std::string file_name;
  ByteView data;
};

/// Status and body of an HTTP answer.
struct HttpReply {
  long status = 0;
  std::string body;
};

/// Status and body of a GET; `content_range` holds the Content-Range header, if any.
struct HttpDownload {
  long status = 0;
  Bytes body;
  std::string content_range;
};

/// Minimal blocking HTTP client over libcurl.
///
/// Every thread reuses its own easy handle, so consecutive requests of a thread share a
/// keep-alive connection and TLS session. Requests abort when `stop` is requested
/// (CancelledError) or after `timeout` (NetworkError); TCP keep-alive detects dead peers.
/// There is deliberately no stall timeout: after an upload the Bot API server stays silent
/// while it forwards the file to Telegram. curl_global_init must run before the first request.
namespace http {

/// POSTs `fields` and an optional `file` as multipart/form-data, or an empty form when there is
/// neither: api.telegram.org refuses a multipart body without parts.
HttpReply post_form(const std::string& url, std::span<const HttpField> fields, const HttpFile* file,
                    std::chrono::seconds timeout, std::stop_token stop);

/// GETs `url`, optionally only bytes [range.first, range.second] (inclusive).
/// @param expected_size Capacity reserved for the body.
HttpDownload get(const std::string& url, std::optional<std::pair<std::uint64_t, std::uint64_t>> range,
                 std::uint64_t expected_size, std::chrono::seconds timeout, std::stop_token stop);

}  // namespace http

}  // namespace tgvault
