// tgvault: encrypted, deduplicated file storage in a Telegram chat. See `tgvault --help`.

#include <csignal>
#include <cstdlib>
#include <iostream>
#include <pthread.h>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include <curl/curl.h>

#include <tgvault/config.hpp>
#include <tgvault/errors.hpp>

#include "args.hpp"
#include "commands.hpp"
#include "terminal.hpp"

namespace {

constexpr int kExitError = 1;
constexpr int kExitUsage = 2;
constexpr int kExitInterrupted = 130;

/// Replaces the bot token, plain or URL-encoded, with "<token>": error texts may quote URLs
/// or echo requests, and the token is a credential.
std::string redact(std::string text, const std::string& token) {
  if (token.empty()) {
    return text;
  }
  const std::size_t colon = token.find(':');
  std::vector<std::string> forms{token};
  if (colon != std::string::npos) {
    const std::string head = token.substr(0, colon);
    const std::string tail = token.substr(colon + 1);
    forms.push_back(head + "%3A" + tail);
    forms.push_back(head + "%3a" + tail);
    forms.push_back(tail);
  }
  for (const std::string& form : forms) {
    for (std::size_t at = text.find(form); at != std::string::npos; at = text.find(form, at)) {
      text.replace(at, form.size(), "<token>");
    }
  }
  return text;
}

/// Turns the first SIGINT or SIGTERM into a stop request, so transfers stop cleanly and keep
/// their checkpoints; a second one exits at once, after turning a prompt's echo back on.
/// Signals are blocked in every other thread.
void watch_signals(const std::stop_source& stop) {
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  pthread_sigmask(SIG_BLOCK, &signals, nullptr);
  std::thread([signals, stop]() mutable {
    int signal = 0;
    while (sigwait(&signals, &signal) == 0) {
      if (stop.stop_requested()) {
        tgvault::cli::restore_terminal_before_exit();
        std::_Exit(kExitInterrupted);
      }
      stop.request_stop();
    }
  }).detach();
}

std::optional<std::string> environment(std::string_view name) {
  const char* value = std::getenv(std::string(name).c_str());  // NOLINT(concurrency-mt-unsafe): read before threads
  return value == nullptr ? std::nullopt : std::optional<std::string>(value);
}

}  // namespace

int main(int argc, char** argv) {
  const std::vector<std::string_view> args(argv + 1, argv + argc);  // NOLINT(*-pointer-arithmetic)
  tgvault::cli::Command command;
  try {
    command = tgvault::cli::parse_args(args);
  } catch (const tgvault::cli::UsageError& error) {
    std::cerr << "tgvault: error: " << error.what() << "\n\n" << tgvault::cli::usage();
    return kExitUsage;
  }
  if (command.name == "help") {
    std::cout << tgvault::cli::usage();
    return 0;
  }
  if (command.name == "version") {
    std::cout << "tgvault " << TGVAULT_VERSION << "\n";
    return 0;
  }
  std::string token;
  try {
    const tgvault::Settings settings = tgvault::Settings::from_env(environment);
    token = settings.bot.token;
    const std::stop_source stop;
    watch_signals(stop);
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
      throw tgvault::VaultError("libcurl failed to initialize");
    }
    const int code = tgvault::cli::run(command, settings, stop.get_token());
    std::cout.flush();
    return code;
  } catch (const tgvault::CancelledError&) {
    std::cerr << "tgvault: interrupted\n";
    return kExitInterrupted;
  } catch (const std::exception& error) {
    std::cerr << "tgvault: error: " << redact(error.what(), token) << "\n";
    return kExitError;
  }
}
