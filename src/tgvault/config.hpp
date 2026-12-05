#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include <tgvault/telegram.hpp>
#include <tgvault/vault.hpp>

namespace tgvault {

/// Everything the CLI reads from the environment:
///
///   TGVAULT_BOT_TOKEN        bot token from @BotFather (required)
///   TGVAULT_CHAT_ID          chat that holds the vault (numeric id or @channel)
///   TGVAULT_PASSPHRASE       vault passphrase (asked on the terminal when unset)
///   TGVAULT_API_URL          Bot API server, default https://api.telegram.org
///   TGVAULT_LOCAL_MODE       1 when that server runs with --local
///   TGVAULT_LOCAL_FILES_MAP  SERVER_DIR:LOCAL_DIR when the server's --dir is mounted elsewhere
///   TGVAULT_PACK_SIZE        pack documents, e.g. 20M (cloud default and maximum), 64M local default
///   TGVAULT_UPLOADS          packs uploaded at once (default 4)
///   TGVAULT_DOWNLOADS        packs downloaded at once (default 8)
///   TGVAULT_THREADS          hashing/compression/encryption threads (default: one per CPU)
///   TGVAULT_SEND_RATE        messages per second to the chat (default 1, 0 = no pacing)
///   TGVAULT_ZSTD_LEVEL       zstd level 1..19, 0 = no compression (default 3)
///   TGVAULT_CACHE_DIR        catalog cache, default $XDG_CACHE_HOME/tgvault or ~/.cache/tgvault
struct Settings {
  BotApiConfig bot;
  EngineOptions engine;
  std::string passphrase;
  std::filesystem::path cache_root;

  /// Looks up an environment variable; std::nullopt when unset.
  using Lookup = std::function<std::optional<std::string>(std::string_view)>;

  /// Reads and validates the settings. Throws VaultError naming the variable at fault.
  static Settings from_env(const Lookup& env);

  /// Throws VaultError unless TGVAULT_CHAT_ID was set.
  void require_chat_id() const;

  /// The cache directory of this bot and chat: <cache_root>/<bot id>-<chat id>.
  [[nodiscard]] std::filesystem::path vault_cache_dir() const;
};

/// Parses "123", "64K", "20M" or "1G" (binary units, case-insensitive). Throws VaultError.
std::uint64_t parse_size(std::string_view text);

}  // namespace tgvault
