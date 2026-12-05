#include "commands.hpp"

#include <format>
#include <iostream>
#include <optional>

#include <tgvault/cache.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/scan.hpp>
#include <tgvault/telegram.hpp>
#include <tgvault/vault.hpp>

#include "terminal.hpp"

namespace tgvault::cli {

namespace {

std::string passphrase_for(const Settings& settings, bool confirm, std::stop_token stop) {
  if (!settings.passphrase.empty()) {
    return settings.passphrase;
  }
  if (!stdin_is_terminal()) {
    throw VaultError("TGVAULT_PASSPHRASE is not set and there is no terminal to ask for it");
  }
  std::string passphrase = read_secret("Vault passphrase: ", stop);
  if (confirm && read_secret("Repeat the passphrase: ", stop) != passphrase) {
    throw VaultError("the passphrases do not match");
  }
  return passphrase;
}

/// The last component of a vault name or prefix, as a relative path.
std::filesystem::path last_part(std::string_view name) {
  while (name.ends_with('/')) {
    name.remove_suffix(1);
  }
  const std::size_t slash = name.rfind('/');
  return {name.substr(slash == std::string_view::npos ? 0 : slash + 1)};
}

int show_chats(TelegramTransport& transport, std::stop_token stop) {
  const std::string username = transport.bot_username(stop);
  const std::vector<ChatSummary> chats = transport.recent_chats(stop);
  if (chats.empty()) {
    std::cout << "no recent chats: send /start to @" << username << " (or add it to a group), then run this again\n";
    return 0;
  }
  std::cout << std::format("{:>16}  {:<10}  NAME\n", "CHAT ID", "TYPE");
  for (const ChatSummary& chat : chats) {
    std::cout << std::format("{:>16}  {:<10}  {}\n", chat.id, chat.type, chat.name);
  }
  return 0;
}

int list(const Vault& vault, const Command& command) {
  const State& state = vault.state();
  if (state.files().empty()) {
    std::cout << "the vault is empty\n";
    return 0;
  }
  const std::string prefix = command.positionals.empty() ? std::string() : command.positionals.front();
  const std::vector<const FileEntry*> entries = state.files_under(prefix);
  if (entries.empty()) {
    std::cout << "no files under " << prefix << "\n";
    return 0;
  }
  std::cout << std::format("{:>10}  {:<19}  NAME\n", "SIZE", "MODIFIED (UTC)");
  std::uint64_t total = 0;
  for (const FileEntry* entry : entries) {
    std::cout << std::format("{:>10}  {:<19}  {}\n", format_size(entry->size), format_time(entry->mtime_ns),
                             entry->name);
    total += entry->size;
  }
  const CatalogStats stats = state.stats();
  std::cout << std::format("{} file(s), {}; vault: {} pack(s), {} stored\n", entries.size(), format_size(total),
                           stats.packs, format_size(stats.stored_bytes));
  return 0;
}

int put(Vault& vault, const Command& command, std::stop_token stop) {
  const std::vector<std::filesystem::path> paths(command.positionals.begin(), command.positionals.end());
  ScanResult scan = scan_paths(paths, command.vault_name);
  if (scan.skipped > 0) {
    std::cerr << "tgvault: note: skipped " << scan.skipped
              << " entries that are not regular files (symlinks, sockets, devices)\n";
  }
  TransferProgress progress;
  PutReport report;
  {
    const ProgressLine line("put", progress);
    report = vault.put(std::move(scan.files), command.replace, progress, stop);
  }
  for (const auto& [name, reason] : report.failures) {
    std::cerr << "tgvault: error: " << name << ": " << reason << "\n";
  }
  std::cout << std::format("stored {} file(s), {}: {} new, {} replaced, {} unchanged; uploaded {} in {} pack(s)\n",
                           report.added + report.replaced + report.unchanged, format_size(report.total_bytes),
                           report.added, report.replaced, report.unchanged, format_size(report.uploaded_bytes),
                           report.packs);
  return report.failures.empty() ? 0 : 1;
}

int get(Vault& vault, const Command& command, std::stop_token stop) {
  const std::string& name = command.positionals.front();
  const std::optional<std::filesystem::path> given =
      command.positionals.size() > 1 ? std::optional(std::filesystem::path(command.positionals[1])) : std::nullopt;
  const State& state = vault.state();
  TransferProgress progress;
  if (const FileEntry* entry = name.ends_with('/') ? nullptr : state.file(name)) {
    std::filesystem::path destination = given.value_or(last_part(name));
    if (given && std::filesystem::is_directory(*given)) {
      destination = *given / last_part(name);
    }
    {
      const ProgressLine line("get", progress);
      vault.get({{entry, destination}}, command.overwrite, progress, stop);
    }
    std::cout << std::format("restored {} to {} ({}, verified)\n", name, destination.string(),
                             format_size(entry->size));
    return 0;
  }
  const std::string prefix = name.ends_with('/') ? name : name + "/";
  const std::vector<const FileEntry*> entries = state.files_under(prefix);
  if (entries.empty()) {
    throw VaultError("'" + name + "' is not in the vault");
  }
  const std::filesystem::path root = given.value_or(last_part(prefix));
  std::vector<GetTarget> targets;
  std::uint64_t total = 0;
  for (const FileEntry* entry : entries) {
    validate_name(entry->name);
    targets.push_back({entry, root / entry->name.substr(prefix.size())});
    total += entry->size;
  }
  {
    const ProgressLine line("get", progress);
    vault.get(targets, command.overwrite, progress, stop);
  }
  std::cout << std::format("restored {} file(s) from {} to {} ({}, verified)\n", targets.size(), prefix, root.string(),
                           format_size(total));
  return 0;
}

int remove(Vault& vault, const Command& command, std::stop_token stop) {
  for (const std::string& name : vault.remove(command.positionals, stop)) {
    std::cout << "removed " << name << "\n";
  }
  return 0;
}

}  // namespace

int run(const Command& command, const Settings& settings, std::stop_token stop) {
  TelegramTransport transport(settings.bot);
  if (command.name == "chats") {
    return show_chats(transport, stop);
  }
  settings.require_chat_id();
  const std::string passphrase = passphrase_for(settings, command.name == "init", stop);
  const CatalogCache cache(settings.vault_cache_dir());
  UniqueFd lock;
  if (command.name == "init" || command.name == "put" || command.name == "rm") {
    lock = cache.lock_writer();
  }
  if (command.name == "init") {
    Vault::create(transport, passphrase, {}, settings.engine, &cache, stop);
    std::cout << "vault created; its root is the pinned message: keep it pinned and never delete it\n";
    return 0;
  }
  const std::unique_ptr<Vault> vault = Vault::open(transport, passphrase, settings.engine, &cache, stop);
  if (!vault->warning().empty()) {
    std::cerr << "tgvault: warning: " << vault->warning() << "\n";
  }
  if (command.name == "ls") {
    return list(*vault, command);
  }
  if (command.name == "put") {
    return put(*vault, command, stop);
  }
  if (command.name == "get") {
    return get(*vault, command, stop);
  }
  return remove(*vault, command, stop);
}

}  // namespace tgvault::cli
