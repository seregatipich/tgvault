#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <limits>

#include <tgvault/config.hpp>
#include <tgvault/errors.hpp>

namespace tgvault {

namespace {

constexpr std::uint64_t kLocalDefaultPackSize = std::uint64_t{64} << 20U;
constexpr std::uint64_t kMinPackSize = std::uint64_t{1} << 20U;
constexpr unsigned kMaxUploads = 32;
constexpr unsigned kMaxDownloads = 64;
constexpr unsigned kMaxThreads = 256;
constexpr double kMaxSendRate = 1000;

std::string lower(std::string_view text) {
  std::string out(text);
  std::ranges::transform(out, out.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

std::string text_or(const Settings::Lookup& env, std::string_view name, std::string fallback) {
  std::optional<std::string> value = env(name);
  return value && !value->empty() ? std::move(*value) : std::move(fallback);
}

template <class T>
T parse_number(std::string_view name, std::string_view text, T min, T max) {
  T value{};
  const auto [end, error] =
      std::from_chars(text.data(), text.data() + text.size(), value);  // NOLINT(*-pointer-arithmetic)
  // Written as !(in range) so that a NaN, which compares false with everything, is rejected too.
  if (error != std::errc() || end != text.data() + text.size() ||
      !(value >= min && value <= max)) {  // NOLINT(*-pointer-arithmetic)
    throw VaultError(std::format("{} must be a number from {} to {}", name, min, max));
  }
  return value;
}

bool parse_flag(std::string_view name, std::string_view text) {
  const std::string value = lower(text);
  if (value == "1" || value == "true" || value == "yes" || value == "on") {
    return true;
  }
  if (value.empty() || value == "0" || value == "false" || value == "no" || value == "off") {
    return false;
  }
  throw VaultError(std::string(name) + " must be 1 or 0");
}

bool is_token(std::string_view token) {
  const std::size_t colon = token.find(':');
  return colon != std::string_view::npos && colon > 0 && colon + 1 < token.size() &&
         std::ranges::all_of(token.substr(0, colon), [](char c) { return c >= '0' && c <= '9'; }) &&
         std::ranges::all_of(token.substr(colon + 1), [](char c) {
           return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-';
         });
}

bool is_chat_id(std::string_view chat) {
  if (chat.starts_with('@')) {
    return chat.size() > 4 && std::ranges::all_of(chat.substr(1), [](char c) {
             return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
           });
  }
  const std::string_view digits = chat.starts_with('-') ? chat.substr(1) : chat;
  return !digits.empty() && digits.size() <= 20 &&
         std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; });
}

void read_local_server(const Settings::Lookup& env, BotApiConfig& bot) {
  bot.local_mode = parse_flag("TGVAULT_LOCAL_MODE", text_or(env, "TGVAULT_LOCAL_MODE", ""));
  const std::string map = text_or(env, "TGVAULT_LOCAL_FILES_MAP", "");
  if (map.empty()) {
    return;
  }
  const std::size_t colon = map.find(':');
  if (colon == std::string::npos || !map.starts_with('/') || map.find(":/") != colon) {
    throw VaultError("TGVAULT_LOCAL_FILES_MAP must be SERVER_DIR:LOCAL_DIR with two absolute paths");
  }
  bot.server_dir = map.substr(0, colon);
  bot.local_dir = map.substr(colon + 1);
}

void read_engine(const Settings::Lookup& env, const BotApiConfig& bot, EngineOptions& engine) {
  const std::uint64_t limit = bot.local_mode ? kLocalDocumentLimit : kCloudDocumentLimit;
  engine.pack_size = bot.local_mode ? kLocalDefaultPackSize : kCloudDocumentLimit;
  if (const std::optional<std::string> pack = env("TGVAULT_PACK_SIZE"); pack && !pack->empty()) {
    engine.pack_size = parse_size(*pack);
    if (engine.pack_size > limit) {
      throw VaultError(bot.local_mode
                           ? "TGVAULT_PACK_SIZE=" + *pack + " exceeds the 2000 MB a local Bot API server accepts"
                           : "TGVAULT_PACK_SIZE=" + *pack +
                                 " exceeds 20 MiB, the largest document api.telegram.org lets a bot download; "
                                 "use a local Bot API server (TGVAULT_LOCAL_MODE=1) for bigger packs");
    }
    if (engine.pack_size < kMinPackSize) {
      throw VaultError("TGVAULT_PACK_SIZE must be at least 1M");
    }
  }
  engine.uploads = parse_number<unsigned>("TGVAULT_UPLOADS", text_or(env, "TGVAULT_UPLOADS", "4"), 1, kMaxUploads);
  engine.downloads =
      parse_number<unsigned>("TGVAULT_DOWNLOADS", text_or(env, "TGVAULT_DOWNLOADS", "8"), 1, kMaxDownloads);
  engine.threads = parse_number<unsigned>("TGVAULT_THREADS", text_or(env, "TGVAULT_THREADS", "0"), 0, kMaxThreads);
  engine.zstd_level = parse_number<int>("TGVAULT_ZSTD_LEVEL", text_or(env, "TGVAULT_ZSTD_LEVEL", "3"), 0, 19);
}

/// The binary shift of a lower-case size suffix: k, m or g; 0 for anything else.
unsigned unit_shift(char unit) noexcept {
  constexpr unsigned kUnitShift = 10;
  switch (unit) {
    case 'k':
      return kUnitShift;
    case 'm':
      return 2 * kUnitShift;
    case 'g':
      return 3 * kUnitShift;
    default:
      return 0;
  }
}

}  // namespace

std::uint64_t parse_size(std::string_view text) {
  const std::string value = lower(text);
  unsigned shift = 0;
  std::string_view digits = value;
  if (!digits.empty()) {
    shift = unit_shift(digits.back());
    if (shift != 0) {
      digits.remove_suffix(1);
    }
  }
  std::uint64_t number = 0;
  const auto [end, error] =
      std::from_chars(digits.data(), digits.data() + digits.size(), number);             // NOLINT(*-pointer-arithmetic)
  if (digits.empty() || error != std::errc() || end != digits.data() + digits.size() ||  // NOLINT(*-pointer-arithmetic)
      number > (std::numeric_limits<std::uint64_t>::max() >> shift)) {
    throw VaultError("'" + std::string(text) + "' is not a size such as 20M, 512K or 1G");
  }
  return number << shift;
}

Settings Settings::from_env(const Lookup& env) {
  Settings settings;
  BotApiConfig& bot = settings.bot;
  bot.token = text_or(env, "TGVAULT_BOT_TOKEN", "");
  if (bot.token.empty()) {
    throw VaultError("TGVAULT_BOT_TOKEN is not set");
  }
  if (!is_token(bot.token)) {
    throw VaultError("TGVAULT_BOT_TOKEN is malformed: expected <bot id>:<secret> as @BotFather gives it");
  }
  bot.chat_id = text_or(env, "TGVAULT_CHAT_ID", "");
  if (!bot.chat_id.empty() && !is_chat_id(bot.chat_id)) {
    throw VaultError("TGVAULT_CHAT_ID must be a chat id such as 123456789 or a @channelusername");
  }
  bot.api_url = text_or(env, "TGVAULT_API_URL", "https://api.telegram.org");
  while (bot.api_url.ends_with('/')) {
    bot.api_url.pop_back();
  }
  if (!bot.api_url.starts_with("https://") && !bot.api_url.starts_with("http://")) {
    throw VaultError("TGVAULT_API_URL must start with https:// or http://");
  }
  read_local_server(env, bot);
  const std::string rate = text_or(env, "TGVAULT_SEND_RATE", "1");
  bot.send_rate = parse_number<double>("TGVAULT_SEND_RATE", rate, 0, kMaxSendRate);
  read_engine(env, bot, settings.engine);
  settings.passphrase = text_or(env, "TGVAULT_PASSPHRASE", "");
  if (const std::string dir = text_or(env, "TGVAULT_CACHE_DIR", ""); !dir.empty()) {
    settings.cache_root = dir;
  } else if (const std::string xdg = text_or(env, "XDG_CACHE_HOME", ""); !xdg.empty()) {
    settings.cache_root = std::filesystem::path(xdg) / "tgvault";
  } else if (const std::string home = text_or(env, "HOME", ""); !home.empty()) {
    settings.cache_root = std::filesystem::path(home) / ".cache" / "tgvault";
  }
  return settings;
}

void Settings::require_chat_id() const {
  if (bot.chat_id.empty()) {
    throw VaultError("TGVAULT_CHAT_ID is not set; find it with `tgvault chats`");
  }
}

std::filesystem::path Settings::vault_cache_dir() const {
  if (cache_root.empty()) {
    throw VaultError("set TGVAULT_CACHE_DIR or HOME: tgvault needs a directory for its catalog cache");
  }
  std::string chat = bot.chat_id;
  std::ranges::replace_if(
      chat, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) == 0 && c != '-'; }, '_');
  return cache_root / (bot.token.substr(0, bot.token.find(':')) + "-" + chat);
}

}  // namespace tgvault
