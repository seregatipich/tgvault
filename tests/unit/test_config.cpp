#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include <tgvault/config.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/telegram.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;

constexpr std::string_view kToken = "123456:AAH-secret_Token";
constexpr std::uint64_t kMiB = std::uint64_t{1} << 20U;

using Env = std::map<std::string, std::string, std::less<>>;

Settings::Lookup lookup(const Env& env) {
  return [env](std::string_view name) -> std::optional<std::string> {
    const auto it = env.find(name);
    if (it == env.end()) {
      return std::nullopt;
    }
    return it->second;
  };
}

/// A valid environment (token only) with `extra` added or replaced.
Env with(const Env& extra) {
  Env env{{"TGVAULT_BOT_TOKEN", std::string(kToken)}};
  for (const auto& [name, value] : extra) {
    env[name] = value;
  }
  return env;
}

Settings settings_of(const Env& extra) {
  return Settings::from_env(lookup(with(extra)));
}

std::string error_for(const Env& extra) {
  return error_of<VaultError>([&] { (void)settings_of(extra); });
}

/// True when the settings parse; a VaultError fails the test with its message.
bool accepted(const Env& extra) {
  try {
    (void)settings_of(extra);
    return true;
  } catch (const VaultError& error) {
    ADD_FAILURE() << error.what();
    return false;
  }
}

TEST(Settings, MissingTokenIsRejected) {
  EXPECT_EQ(error_of<VaultError>([] { (void)Settings::from_env(lookup({})); }), "TGVAULT_BOT_TOKEN is not set");
}

TEST(Settings, EmptyTokenCountsAsMissing) {
  EXPECT_EQ(error_for({{"TGVAULT_BOT_TOKEN", ""}}), "TGVAULT_BOT_TOKEN is not set");
}

TEST(Settings, MalformedTokensAreRejected) {
  for (const std::string token :
       {"123456", ":secret", "123456:", "12a456:secret", "123456:sec ret", "123456:sec/ret"}) {
    EXPECT_EQ(error_for({{"TGVAULT_BOT_TOKEN", token}}),
              "TGVAULT_BOT_TOKEN is malformed: expected <bot id>:<secret> as @BotFather gives it")
        << token;
  }
}

TEST(Settings, ValidTokenIsKept) {
  EXPECT_EQ(settings_of({}).bot.token, kToken);
}

TEST(Settings, ChatIdIsOptionalUntilRequired) {
  const Settings settings = settings_of({});
  EXPECT_TRUE(settings.bot.chat_id.empty());
  EXPECT_EQ(error_of<VaultError>([&] { settings.require_chat_id(); }),
            "TGVAULT_CHAT_ID is not set; find it with `tgvault chats`");
}

TEST(Settings, RequireChatIdPassesWhenSet) {
  const Settings settings = settings_of({{"TGVAULT_CHAT_ID", "-100123"}});
  EXPECT_EQ(settings.bot.chat_id, "-100123");
  EXPECT_NO_THROW(settings.require_chat_id());
}

TEST(Settings, AcceptsNumericAndUsernameChatIds) {
  for (const std::string chat : {"123456789", "-1001234567890", "@my_channel"}) {
    EXPECT_EQ(settings_of({{"TGVAULT_CHAT_ID", chat}}).bot.chat_id, chat);
  }
}

TEST(Settings, RejectsMalformedChatIds) {
  for (const std::string chat : {"abc", "-", "@abc", "@has-dash", "12 3", "123456789012345678901"}) {
    EXPECT_EQ(error_for({{"TGVAULT_CHAT_ID", chat}}),
              "TGVAULT_CHAT_ID must be a chat id such as 123456789 or a @channelusername")
        << chat;
  }
}

TEST(Settings, Defaults) {
  const Settings settings = settings_of({});
  EXPECT_EQ(settings.bot.api_url, "https://api.telegram.org");
  EXPECT_FALSE(settings.bot.local_mode);
  EXPECT_DOUBLE_EQ(settings.bot.send_rate, 1.0);
  EXPECT_EQ(settings.engine.pack_size, kCloudDocumentLimit);
  EXPECT_EQ(settings.engine.uploads, 4U);
  EXPECT_EQ(settings.engine.downloads, 8U);
  EXPECT_EQ(settings.engine.threads, 0U);
  EXPECT_EQ(settings.engine.zstd_level, 3);
  EXPECT_TRUE(settings.passphrase.empty());
}

/// A numeric setting, its inclusive bounds, and the message for a value out of them.
struct NumericCase {
  std::string name;
  std::string min;
  std::string max;
  std::string below;
  std::string above;
  std::string message;
};

std::vector<NumericCase> numeric_cases() {
  return {
      {"TGVAULT_UPLOADS", "1", "32", "0", "33", "TGVAULT_UPLOADS must be a number from 1 to 32"},
      {"TGVAULT_DOWNLOADS", "1", "64", "0", "65", "TGVAULT_DOWNLOADS must be a number from 1 to 64"},
      {"TGVAULT_THREADS", "0", "256", "-1", "257", "TGVAULT_THREADS must be a number from 0 to 256"},
      {"TGVAULT_ZSTD_LEVEL", "0", "19", "-1", "20", "TGVAULT_ZSTD_LEVEL must be a number from 0 to 19"},
      {"TGVAULT_SEND_RATE", "0", "1000", "-0.5", "1000.5", "TGVAULT_SEND_RATE must be a number from 0 to 1000"},
  };
}

TEST(Settings, NumericSettingsAcceptTheirBounds) {
  for (const NumericCase& item : numeric_cases()) {
    EXPECT_TRUE(accepted({{item.name, item.min}})) << item.name;
    EXPECT_TRUE(accepted({{item.name, item.max}})) << item.name;
  }
}

TEST(Settings, NumericSettingsRejectValuesOutOfBounds) {
  for (const NumericCase& item : numeric_cases()) {
    EXPECT_EQ(error_for({{item.name, item.below}}), item.message) << item.name;
    EXPECT_EQ(error_for({{item.name, item.above}}), item.message) << item.name;
  }
}

TEST(Settings, NumericSettingsRejectNonNumbers) {
  for (const NumericCase& item : numeric_cases()) {
    for (const std::string text : {"x", "4x", " 4", "+4"}) {
      EXPECT_EQ(error_for({{item.name, text}}), item.message) << item.name << "=" << text;
    }
  }
}

TEST(Settings, NumericSettingsAreStored) {
  const Settings settings = settings_of({{"TGVAULT_UPLOADS", "32"},
                                         {"TGVAULT_DOWNLOADS", "1"},
                                         {"TGVAULT_THREADS", "256"},
                                         {"TGVAULT_ZSTD_LEVEL", "0"},
                                         {"TGVAULT_SEND_RATE", "2.5"}});
  EXPECT_EQ(settings.engine.uploads, 32U);
  EXPECT_EQ(settings.engine.downloads, 1U);
  EXPECT_EQ(settings.engine.threads, 256U);
  EXPECT_EQ(settings.engine.zstd_level, 0);
  EXPECT_DOUBLE_EQ(settings.bot.send_rate, 2.5);
}

TEST(Settings, SendRateRejectsNanAndInfinity) {
  for (const std::string text : {"nan", "NaN", "inf", "-inf"}) {
    EXPECT_EQ(error_for({{"TGVAULT_SEND_RATE", text}}), "TGVAULT_SEND_RATE must be a number from 0 to 1000") << text;
  }
}

TEST(ParseSize, PlainBytes) {
  EXPECT_EQ(parse_size("0"), 0U);
  EXPECT_EQ(parse_size("123"), 123U);
}

TEST(ParseSize, BinarySuffixesInEitherCase) {
  EXPECT_EQ(parse_size("64K"), 64U << 10U);
  EXPECT_EQ(parse_size("64k"), 64U << 10U);
  EXPECT_EQ(parse_size("20M"), 20 * kMiB);
  EXPECT_EQ(parse_size("20m"), 20 * kMiB);
  EXPECT_EQ(parse_size("1G"), std::uint64_t{1} << 30U);
  EXPECT_EQ(parse_size("1g"), std::uint64_t{1} << 30U);
}

TEST(ParseSize, RejectsInvalidSizes) {
  for (const std::string text :
       {"", "M", "20MB", "20 M", " 20M", "-1", "+1", "1.5M", "20T", "abc", "18446744073709551616", "17179869184G"}) {
    EXPECT_EQ(error_of<VaultError>([&] { (void)parse_size(text); }),
              "'" + text + "' is not a size such as 20M, 512K or 1G")
        << text;
  }
}

TEST(ParseSize, LargestValueThatFits) {
  EXPECT_EQ(parse_size("17179869183G"), std::uint64_t{17179869183} << 30U);
}

TEST(Settings, PackSizeIsParsed) {
  EXPECT_EQ(settings_of({{"TGVAULT_PACK_SIZE", "8M"}}).engine.pack_size, 8 * kMiB);
}

TEST(Settings, PackSizeInvalidTextIsRejected) {
  EXPECT_EQ(error_for({{"TGVAULT_PACK_SIZE", "big"}}), "'big' is not a size such as 20M, 512K or 1G");
}

TEST(Settings, CloudPackSizeLimitIs20MiB) {
  EXPECT_EQ(settings_of({{"TGVAULT_PACK_SIZE", "20M"}}).engine.pack_size, kCloudDocumentLimit);
  EXPECT_EQ(error_for({{"TGVAULT_PACK_SIZE", "20481K"}}),
            "TGVAULT_PACK_SIZE=20481K exceeds 20 MiB, the largest document api.telegram.org lets a bot download; "
            "use a local Bot API server (TGVAULT_LOCAL_MODE=1) for bigger packs");
}

TEST(Settings, PackSizeMinimumIs1MiB) {
  EXPECT_EQ(settings_of({{"TGVAULT_PACK_SIZE", "1M"}}).engine.pack_size, kMiB);
  EXPECT_EQ(error_for({{"TGVAULT_PACK_SIZE", "1023K"}}), "TGVAULT_PACK_SIZE must be at least 1M");
  EXPECT_EQ(error_for({{"TGVAULT_PACK_SIZE", "0"}}), "TGVAULT_PACK_SIZE must be at least 1M");
}

TEST(Settings, LocalModeDefaultsTo64MiBPacks) {
  const Settings settings = settings_of({{"TGVAULT_LOCAL_MODE", "1"}});
  EXPECT_TRUE(settings.bot.local_mode);
  EXPECT_EQ(settings.engine.pack_size, 64 * kMiB);
}

TEST(Settings, LocalModeAllowsPacksUpTo2000MB) {
  EXPECT_EQ(settings_of({{"TGVAULT_LOCAL_MODE", "1"}, {"TGVAULT_PACK_SIZE", "2000000000"}}).engine.pack_size,
            kLocalDocumentLimit);
  EXPECT_EQ(error_for({{"TGVAULT_LOCAL_MODE", "1"}, {"TGVAULT_PACK_SIZE", "2000000001"}}),
            "TGVAULT_PACK_SIZE=2000000001 exceeds the 2000 MB a local Bot API server accepts");
}

TEST(Settings, LocalModeFlagValues) {
  for (const std::string text : {"1", "true", "YES", "On"}) {
    EXPECT_TRUE(settings_of({{"TGVAULT_LOCAL_MODE", text}}).bot.local_mode) << text;
  }
  for (const std::string text : {"", "0", "false", "No", "OFF"}) {
    EXPECT_FALSE(settings_of({{"TGVAULT_LOCAL_MODE", text}}).bot.local_mode) << text;
  }
  EXPECT_EQ(error_for({{"TGVAULT_LOCAL_MODE", "2"}}), "TGVAULT_LOCAL_MODE must be 1 or 0");
}

TEST(Settings, ApiUrlOverrideDropsTrailingSlashes) {
  EXPECT_EQ(settings_of({{"TGVAULT_API_URL", "http://127.0.0.1:8081//"}}).bot.api_url, "http://127.0.0.1:8081");
  EXPECT_EQ(settings_of({{"TGVAULT_API_URL", "https://bot.example"}}).bot.api_url, "https://bot.example");
}

TEST(Settings, ApiUrlNeedsHttpScheme) {
  EXPECT_EQ(error_for({{"TGVAULT_API_URL", "ftp://bot.example"}}),
            "TGVAULT_API_URL must start with https:// or http://");
  EXPECT_EQ(error_for({{"TGVAULT_API_URL", "bot.example"}}), "TGVAULT_API_URL must start with https:// or http://");
}

TEST(Settings, LocalFilesMapSplitsServerAndLocalDirs) {
  const Settings settings = settings_of({{"TGVAULT_LOCAL_FILES_MAP", "/var/lib/telegram-bot-api:/mnt/tg"}});
  EXPECT_EQ(settings.bot.server_dir, "/var/lib/telegram-bot-api");
  EXPECT_EQ(settings.bot.local_dir, "/mnt/tg");
}

TEST(Settings, LocalFilesMapUnsetLeavesDirsEmpty) {
  const Settings settings = settings_of({});
  EXPECT_TRUE(settings.bot.server_dir.empty());
  EXPECT_TRUE(settings.bot.local_dir.empty());
}

TEST(Settings, LocalFilesMapRejectsMalformedValues) {
  for (const std::string map : {"/server", "server:/local", "/server:local", ":/local", "/server:"}) {
    EXPECT_EQ(error_for({{"TGVAULT_LOCAL_FILES_MAP", map}}),
              "TGVAULT_LOCAL_FILES_MAP must be SERVER_DIR:LOCAL_DIR with two absolute paths")
        << map;
  }
}

TEST(Settings, PassphraseIsRead) {
  EXPECT_EQ(settings_of({{"TGVAULT_PASSPHRASE", "correct horse"}}).passphrase, "correct horse");
}

TEST(Settings, CacheRootPrefersTheOverride) {
  const Settings settings =
      settings_of({{"TGVAULT_CACHE_DIR", "/tmp/c"}, {"XDG_CACHE_HOME", "/xdg"}, {"HOME", "/home/u"}});
  EXPECT_EQ(settings.cache_root, std::filesystem::path("/tmp/c"));
}

TEST(Settings, CacheRootFallsBackToXdgCacheHome) {
  EXPECT_EQ(settings_of({{"XDG_CACHE_HOME", "/xdg"}, {"HOME", "/home/u"}}).cache_root,
            std::filesystem::path("/xdg/tgvault"));
}

TEST(Settings, CacheRootFallsBackToHome) {
  EXPECT_EQ(settings_of({{"HOME", "/home/u"}}).cache_root, std::filesystem::path("/home/u/.cache/tgvault"));
}

TEST(Settings, VaultCacheDirWithoutCacheRootIsAnError) {
  const Settings settings = settings_of({});
  EXPECT_TRUE(settings.cache_root.empty());
  EXPECT_EQ(error_of<VaultError>([&] { (void)settings.vault_cache_dir(); }),
            "set TGVAULT_CACHE_DIR or HOME: tgvault needs a directory for its catalog cache");
}

TEST(Settings, VaultCacheDirIsBotIdAndChatId) {
  EXPECT_EQ(settings_of({{"TGVAULT_CACHE_DIR", "/c"}, {"TGVAULT_CHAT_ID", "-100123"}}).vault_cache_dir(),
            std::filesystem::path("/c/123456--100123"));
}

TEST(Settings, VaultCacheDirSanitizesUsernames) {
  EXPECT_EQ(settings_of({{"TGVAULT_CACHE_DIR", "/c"}, {"TGVAULT_CHAT_ID", "@my_channel"}}).vault_cache_dir(),
            std::filesystem::path("/c/123456-_my_channel"));
}

}  // namespace
}  // namespace tgvault
