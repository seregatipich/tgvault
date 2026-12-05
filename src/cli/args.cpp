#include "args.hpp"

#include <array>
#include <cstddef>

namespace tgvault::cli {

namespace {

struct Spec {
  std::string_view name;
  std::size_t min_positionals;
  std::size_t max_positionals;
};

constexpr std::size_t kMany = static_cast<std::size_t>(-1);
constexpr std::array<Spec, 6> kSpecs{{
    {"init", 0, 0},
    {"put", 1, kMany},
    {"get", 1, 2},
    {"ls", 0, 1},
    {"rm", 1, kMany},
    {"chats", 0, 0},
}};

/// The spec of command `name`, or nullptr for an unknown command.
const Spec* find_spec(std::string_view name) noexcept {
  for (const Spec& spec : kSpecs) {
    if (spec.name == name) {
      return &spec;
    }
  }
  return nullptr;
}

/// Applies one option of `command`; returns how many arguments it consumed.
std::size_t take_option(Command& command, std::span<const std::string_view> args, std::size_t i) {
  const std::string_view arg = args[i];
  if (command.name == "put" && (arg == "--name" || arg.starts_with("--name="))) {
    if (arg == "--name") {
      if (i + 1 >= args.size()) {
        throw UsageError("--name needs a value");
      }
      command.vault_name = std::string(args[i + 1]);
      return 2;
    }
    command.vault_name = std::string(arg.substr(7));
    return 1;
  }
  if (command.name == "put" && arg == "--replace") {
    command.replace = true;
    return 1;
  }
  if (command.name == "get" && arg == "--overwrite") {
    command.overwrite = true;
    return 1;
  }
  throw UsageError("unknown option " + std::string(arg) + " for " + command.name);
}

}  // namespace

Command parse_args(std::span<const std::string_view> args) {
  Command command;
  if (args.empty()) {
    throw UsageError("a command is required");
  }
  const std::string_view first = args.front();
  if (first == "-h" || first == "--help" || first == "help") {
    command.name = "help";
    return command;
  }
  if (first == "--version") {
    command.name = "version";
    return command;
  }
  const Spec* spec = find_spec(first);
  if (spec == nullptr) {
    throw UsageError("unknown command '" + std::string(first) + "'");
  }
  command.name = std::string(first);
  bool options_done = false;
  for (std::size_t i = 1; i < args.size();) {
    const std::string_view arg = args[i];
    if (!options_done && (arg == "-h" || arg == "--help")) {
      command = Command{"help", {}, {}, false, false};
      return command;
    }
    if (!options_done && arg == "--") {
      options_done = true;
      ++i;
    } else if (!options_done && arg.size() > 1 && arg.starts_with('-')) {
      i += take_option(command, args, i);
    } else {
      command.positionals.emplace_back(arg);
      ++i;
    }
  }
  if (command.positionals.size() < spec->min_positionals || command.positionals.size() > spec->max_positionals) {
    throw UsageError("wrong number of arguments for " + command.name);
  }
  if (command.vault_name && command.positionals.size() != 1) {
    throw UsageError("--name needs exactly one PATH");
  }
  return command;
}

std::string usage() {
  return R"(usage: tgvault COMMAND [ARGS]

Encrypted, deduplicated file storage in a Telegram chat with your bot.

commands:
  init                          create a vault in the chat and pin its root
  put PATH... [--name NAME] [--replace]
                                store files or whole directories; unchanged files are skipped
  get NAME [DEST] [--overwrite] restore a file, or every file under NAME/ (a trailing / or a directory)
  ls [PREFIX]                   list stored files
  rm NAME...                    remove files from the vault (NAME/ removes a directory)
  chats                         show chats that recently wrote to the bot, with their ids

environment:
  TGVAULT_BOT_TOKEN        bot token from @BotFather (required)
  TGVAULT_CHAT_ID          chat that holds the vault; find it with `tgvault chats`
  TGVAULT_PASSPHRASE       vault passphrase; asked on the terminal when unset
  TGVAULT_API_URL          your own Bot API server, e.g. http://127.0.0.1:8081
  TGVAULT_LOCAL_MODE=1     that server runs with --local: packs up to 2000 MB
  TGVAULT_LOCAL_FILES_MAP  SERVER_DIR:LOCAL_DIR if its --dir is mounted elsewhere here
  TGVAULT_PACK_SIZE        pack document size (default and cloud maximum 20M; local default 64M)
  TGVAULT_UPLOADS          packs uploaded at once (default 4)
  TGVAULT_DOWNLOADS        packs downloaded at once (default 8)
  TGVAULT_THREADS          hashing, compression and encryption threads (default: one per CPU)
  TGVAULT_SEND_RATE        messages per second to the chat (default 1; 0 turns pacing off)
  TGVAULT_ZSTD_LEVEL       zstd level 1-19, 0 = store uncompressed (default 3)
  TGVAULT_CACHE_DIR        catalog cache (default $XDG_CACHE_HOME/tgvault or ~/.cache/tgvault)
)";
}

}  // namespace tgvault::cli
