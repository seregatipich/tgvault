#include "terminal.hpp"

#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <format>
#include <iostream>
#include <termios.h>
#include <unistd.h>

#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>

namespace tgvault::cli {

namespace {

constexpr std::array<std::string_view, 5> kUnits{"B", "KiB", "MiB", "GiB", "TiB"};
constexpr double kUnitStep = 1024.0;
constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
constexpr std::chrono::milliseconds kRedraw{250};

/// Writes to the terminal; a failed echo of a prompt is not worth an error.
void say(int fd, std::string_view text) noexcept {
  const ssize_t written = ::write(fd, text.data(), text.size());
  static_cast<void>(written);
}

}  // namespace

bool stdin_is_terminal() noexcept {
  return ::isatty(STDIN_FILENO) == 1;
}

bool stderr_is_terminal() noexcept {
  return ::isatty(STDERR_FILENO) == 1;
}

std::string read_secret(const std::string& prompt) {
  const UniqueFd tty(::open("/dev/tty", O_RDWR | O_CLOEXEC));  // NOLINT(*-vararg)
  if (!tty.valid()) {
    throw VaultError(errno_message("cannot open the terminal"));
  }
  say(tty.get(), prompt);
  termios saved{};
  const bool can_hide = ::tcgetattr(tty.get(), &saved) == 0;
  if (can_hide) {
    termios hidden = saved;
    hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    ::tcsetattr(tty.get(), TCSAFLUSH, &hidden);
  }
  std::string line;
  char c = 0;
  while (::read(tty.get(), &c, 1) == 1 && c != '\n') {
    line.push_back(c);
  }
  if (can_hide) {
    ::tcsetattr(tty.get(), TCSAFLUSH, &saved);
  }
  say(tty.get(), "\n");
  if (!line.empty() && line.back() == '\r') {
    line.pop_back();
  }
  return line;
}

std::string format_size(std::uint64_t bytes) {
  if (bytes < 1024) {
    return std::to_string(bytes) + " B";
  }
  auto value = static_cast<double>(bytes);
  std::size_t unit = 0;
  while (value >= kUnitStep && unit + 1 < kUnits.size()) {
    value /= kUnitStep;
    ++unit;
  }
  return std::format("{:.1f} {}", value, kUnits.at(unit));
}

std::string format_time(std::int64_t unix_ns) {
  std::int64_t seconds = unix_ns / kNanosPerSecond;
  if (unix_ns % kNanosPerSecond < 0) {
    --seconds;
  }
  const auto time = static_cast<std::time_t>(seconds);
  std::tm parts{};
  ::gmtime_r(&time, &parts);
  std::array<char, 32> text{};
  const std::size_t size = std::strftime(text.data(), text.size(), "%Y-%m-%d %H:%M:%S", &parts);
  return {text.data(), size};
}

ProgressLine::ProgressLine(std::string label, const TransferProgress& progress)
    : label_(std::move(label)), progress_(&progress) {
  if (!stderr_is_terminal()) {
    return;
  }
  thread_ = std::thread([this] {
    const auto start = std::chrono::steady_clock::now();
    std::unique_lock lock(mutex_);
    while (!wake_.wait_for(lock, kRedraw, [this] { return done_; })) {
      draw(std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count());
    }
    draw(std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count());
    std::cerr << '\n';
  });
}

ProgressLine::~ProgressLine() {
  if (thread_.joinable()) {
    {
      const std::scoped_lock lock(mutex_);
      done_ = true;
    }
    wake_.notify_all();
    thread_.join();
  }
}

void ProgressLine::draw(double seconds) const {
  const std::uint64_t total = progress_->total.load();
  const std::uint64_t done = progress_->done.load();
  const std::uint64_t network = progress_->network.load();
  const double rate = seconds > 0 ? static_cast<double>(network) / seconds : 0;
  std::cerr << std::format("\r{}: {} of {}, {} over the network, {}/s   ", label_, format_size(done),
                           format_size(total), format_size(network), format_size(static_cast<std::uint64_t>(rate)))
            << std::flush;
}

}  // namespace tgvault::cli
