#pragma once

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>

#include <tgvault/vault.hpp>

namespace tgvault::cli {

[[nodiscard]] bool stdin_is_terminal() noexcept;
[[nodiscard]] bool stderr_is_terminal() noexcept;

/// Reads a line from the controlling terminal with echo off, and restores the terminal however
/// the read ends. Throws CancelledError once `stop` is requested (Ctrl+C at the prompt), and
/// VaultError when there is no terminal.
std::string read_secret(const std::string& prompt, std::stop_token stop);

/// Turns the echo back on if a prompt is reading, and keeps prompts from turning it off again.
/// For the thread that ends the process at once, right before it does: prompts block afterwards.
void restore_terminal_before_exit();

/// "512 B", then one decimal and KiB, MiB, GiB or TiB.
std::string format_size(std::uint64_t bytes);

/// "YYYY-MM-DD HH:MM:SS" in UTC.
std::string format_time(std::int64_t unix_ns);

/// Redraws a one-line progress report on stderr a few times a second while alive, if stderr
/// is a terminal; otherwise does nothing.
class ProgressLine {
 public:
  ProgressLine(std::string label, const TransferProgress& progress);
  ProgressLine(const ProgressLine&) = delete;
  ProgressLine(ProgressLine&&) = delete;
  ProgressLine& operator=(const ProgressLine&) = delete;
  ProgressLine& operator=(ProgressLine&&) = delete;
  ~ProgressLine();

 private:
  void draw(double seconds) const;

  std::string label_;
  const TransferProgress* progress_;
  std::mutex mutex_;
  std::condition_variable wake_;
  bool done_ = false;
  std::thread thread_;
};

}  // namespace tgvault::cli
