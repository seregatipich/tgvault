#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <memory>
#include <string_view>

#include <curl/curl.h>

#include <tgvault/http.hpp>

namespace tgvault::http {

namespace {

constexpr long kConnectTimeoutSeconds = 20;
constexpr long kKeepAliveSeconds = 30;
constexpr const char* kUserAgent = "tgvault/" TGVAULT_VERSION;

struct EasyFree {
  void operator()(CURL* handle) const noexcept { curl_easy_cleanup(handle); }
};
struct MimeFree {
  void operator()(curl_mime* mime) const noexcept { curl_mime_free(mime); }
};
struct ListFree {
  void operator()(curl_slist* list) const noexcept { curl_slist_free_all(list); }
};
using HeaderList = std::unique_ptr<curl_slist, ListFree>;

/// The calling thread's easy handle, reset to defaults. curl_easy_reset keeps the connection
/// cache, DNS cache and TLS sessions, which is the point of reusing the handle.
CURL* thread_handle() {
  thread_local const std::unique_ptr<CURL, EasyFree> handle(curl_easy_init());
  if (!handle) {
    throw NetworkError("libcurl could not create a handle");
  }
  curl_easy_reset(handle.get());
  return handle.get();
}

struct Upload {
  ByteView data;
  std::size_t pos = 0;
};

std::size_t read_upload(char* buffer, std::size_t size, std::size_t count, void* arg) {
  auto& upload = *static_cast<Upload*>(arg);
  const std::size_t n = std::min(size * count, upload.data.size() - upload.pos);
  std::memcpy(buffer, upload.data.subspan(upload.pos, n).data(), n);
  upload.pos += n;
  return n;
}

int seek_upload(void* arg, curl_off_t offset, int origin) {
  auto& upload = *static_cast<Upload*>(arg);
  if (origin != SEEK_SET || offset < 0 || static_cast<std::uint64_t>(offset) > upload.data.size()) {
    return CURL_SEEKFUNC_CANTSEEK;
  }
  upload.pos = static_cast<std::size_t>(offset);
  return CURL_SEEKFUNC_OK;
}

std::size_t append_text(char* data, std::size_t size, std::size_t count, void* arg) {
  static_cast<std::string*>(arg)->append(data, size * count);
  return size * count;
}

struct Sink {
  Bytes* body = nullptr;
  std::size_t limit = 0;
  bool overflow = false;
};

std::size_t append_bytes(char* data, std::size_t size, std::size_t count, void* arg) {
  auto& sink = *static_cast<Sink*>(arg);
  const std::size_t n = size * count;
  if (n > sink.limit - sink.body->size()) {
    sink.overflow = true;
    return 0;
  }
  const ByteView bytes = as_bytes(std::string_view(data, n));
  sink.body->insert(sink.body->end(), bytes.begin(), bytes.end());
  return n;
}

std::size_t read_header(char* data, std::size_t size, std::size_t count, void* arg) {
  constexpr std::string_view kName = "content-range:";
  const std::string_view line(data, size * count);
  if (line.size() > kName.size() && std::equal(kName.begin(), kName.end(), line.begin(), [](char a, char b) {
        return a == std::tolower(static_cast<unsigned char>(b));
      })) {
    std::string_view value = line.substr(kName.size());
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
      value.remove_prefix(1);
    }
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
      value.remove_suffix(1);
    }
    *static_cast<std::string*>(arg) = std::string(value);
  }
  return size * count;
}

int check_stop(void* arg, curl_off_t /*dltotal*/, curl_off_t /*dlnow*/, curl_off_t /*ultotal*/, curl_off_t /*ulnow*/) {
  return static_cast<const std::stop_token*>(arg)->stop_requested() ? 1 : 0;
}

using ErrorBuffer = std::array<char, CURL_ERROR_SIZE>;

void set_common(CURL* handle, const std::string& url, std::chrono::seconds timeout, const std::stop_token& stop,
                ErrorBuffer& error) {
  error.front() = '\0';
  curl_easy_setopt(handle, CURLOPT_URL, url.c_str());
  curl_easy_setopt(handle, CURLOPT_PROTOCOLS_STR, "http,https");
  curl_easy_setopt(handle, CURLOPT_FOLLOWLOCATION, 0L);
  curl_easy_setopt(handle, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(handle, CURLOPT_USERAGENT, kUserAgent);
  curl_easy_setopt(handle, CURLOPT_CONNECTTIMEOUT, kConnectTimeoutSeconds);
  curl_easy_setopt(handle, CURLOPT_TIMEOUT, static_cast<long>(timeout.count()));
  curl_easy_setopt(handle, CURLOPT_TCP_KEEPALIVE, 1L);
  curl_easy_setopt(handle, CURLOPT_TCP_KEEPIDLE, kKeepAliveSeconds);
  curl_easy_setopt(handle, CURLOPT_TCP_KEEPINTVL, kKeepAliveSeconds);
  curl_easy_setopt(handle, CURLOPT_ERRORBUFFER, error.data());
  curl_easy_setopt(handle, CURLOPT_NOPROGRESS, 0L);
  curl_easy_setopt(handle, CURLOPT_XFERINFOFUNCTION, check_stop);
  curl_easy_setopt(handle, CURLOPT_XFERINFODATA, &stop);
}

long perform(CURL* handle, const std::stop_token& stop, const ErrorBuffer& error) {
  const CURLcode code = curl_easy_perform(handle);
  if (stop.stop_requested()) {
    throw CancelledError();
  }
  if (code != CURLE_OK) {
    const std::string detail = error.front() != '\0' ? std::string(error.data()) : curl_easy_strerror(code);
    throw NetworkError("network error: " + detail);
  }
  long status = 0;
  curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status);
  return status;
}

}  // namespace

HttpReply post_form(const std::string& url, std::span<const HttpField> fields, const HttpFile* file,
                    std::chrono::seconds timeout, std::stop_token stop) {
  CURL* handle = thread_handle();
  ErrorBuffer error{};
  set_common(handle, url, timeout, stop, error);
  std::unique_ptr<curl_mime, MimeFree> mime;
  Upload upload;
  if (fields.empty() && file == nullptr) {
    // api.telegram.org answers a multipart body without parts with a bare 400.
    curl_easy_setopt(handle, CURLOPT_POSTFIELDS, "");
  } else {
    mime.reset(curl_mime_init(handle));
    if (!mime) {
      throw NetworkError("libcurl could not build a request");
    }
    for (const HttpField& field : fields) {
      curl_mimepart* part = curl_mime_addpart(mime.get());
      curl_mime_name(part, field.name.c_str());
      curl_mime_data(part, field.value.data(), field.value.size());
    }
    if (file != nullptr) {
      upload.data = file->data;
      curl_mimepart* part = curl_mime_addpart(mime.get());
      curl_mime_name(part, file->field.c_str());
      curl_mime_filename(part, file->file_name.c_str());
      curl_mime_type(part, "application/octet-stream");
      curl_mime_data_cb(part, static_cast<curl_off_t>(file->data.size()), read_upload, seek_upload, nullptr, &upload);
    }
    curl_easy_setopt(handle, CURLOPT_MIMEPOST, mime.get());
  }
  // Without "Expect:" curl waits for "100 Continue" before sending a large body.
  const HeaderList headers(curl_slist_append(nullptr, "Expect:"));
  curl_easy_setopt(handle, CURLOPT_HTTPHEADER, headers.get());
  HttpReply reply;
  curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, append_text);
  curl_easy_setopt(handle, CURLOPT_WRITEDATA, &reply.body);
  reply.status = perform(handle, stop, error);
  return reply;
}

HttpDownload get(const std::string& url, std::optional<std::pair<std::uint64_t, std::uint64_t>> range,
                 std::uint64_t expected_size, std::chrono::seconds timeout, std::stop_token stop) {
  CURL* handle = thread_handle();
  ErrorBuffer error{};
  set_common(handle, url, timeout, stop, error);
  HttpDownload download;
  download.body.reserve(static_cast<std::size_t>(expected_size));
  Sink sink{&download.body, static_cast<std::size_t>(expected_size), false};
  curl_easy_setopt(handle, CURLOPT_WRITEFUNCTION, append_bytes);
  curl_easy_setopt(handle, CURLOPT_WRITEDATA, &sink);
  curl_easy_setopt(handle, CURLOPT_HEADERFUNCTION, read_header);
  curl_easy_setopt(handle, CURLOPT_HEADERDATA, &download.content_range);
  std::string range_text;
  if (range) {
    range_text = std::to_string(range->first) + "-" + std::to_string(range->second);
    curl_easy_setopt(handle, CURLOPT_RANGE, range_text.c_str());
  }
  try {
    download.status = perform(handle, stop, error);
  } catch (const NetworkError&) {
    if (sink.overflow) {
      throw IntegrityError("the Bot API server sent more data than the document holds");
    }
    throw;
  }
  return download;
}

}  // namespace tgvault::http
