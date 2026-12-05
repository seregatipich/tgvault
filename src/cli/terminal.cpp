#include "terminal.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fcntl.h>
#include <format>
#include <iostream>
#include <optional>
#include <poll.h>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <utility>

#include <tgvault/errors.hpp>
#include <tgvault/fd.hpp>

namespace tgvault::cli {

namespace {

constexpr std::array<std::string_view, 5> kUnits{"B", "KiB", "MiB", "GiB", "TiB"};
constexpr double kUnitStep = 1024.0;
constexpr std::int64_t kNanosPerSecond = 1'000'000'000;
constexpr std::chrono::milliseconds kRedraw{250};
/// How often a prompt checks for a stop request while it waits for a line.
constexpr int kPromptPollMs = 100;

/// Writes to the terminal; a failed echo of a prompt is not worth an error.
void say(int fd, std::string_view text) noexcept {
  const ssize_t written = ::write(fd, text.data(), text.size());
  static_cast<void>(written);
}

/// Turns the echo of terminal `fd` off while it lives.
class HiddenInput {
 public:
  explicit HiddenInput(int fd) : fd_(fd), active_(::tcgetattr(fd, &saved_) == 0) {
    if (active_) {
      termios hidden = saved_;
      hidden.c_lflag &= ~static_cast<tcflag_t>(ECHO);
      ::tcsetattr(fd_, TCSAFLUSH, &hidden);
    }
  }
  HiddenInput(const HiddenInput&) = delete;
  HiddenInput(HiddenInput&&) = delete;
  HiddenInput& operator=(const HiddenInput&) = delete;
  HiddenInput& operator=(HiddenInput&&) = delete;
  ~HiddenInput() {
    if (active_) {
      ::tcsetattr(fd_, TCSAFLUSH, &saved_);
    }
  }

 private:
  int fd_;
  termios saved_{};
  bool active_;
};

/// Reads one line from terminal `fd`; nothing more once `stop` is requested. Signals are blocked
/// in this thread (main.cpp waits for them in another), so a blocking read would never notice
/// Ctrl+C: it polls instead.
std::optional<std::string> read_line(int fd, const std::stop_token& stop) {
  std::string line;
  pollfd wait{.fd = fd, .events = POLLIN, .revents = 0};
  while (!stop.stop_requested()) {
    const int ready = ::poll(&wait, 1, kPromptPollMs);
    if (ready < 0 && errno != EINTR) {
      throw VaultError(errno_message("cannot read from the terminal"));
    }
    if (ready <= 0) {
      continue;
    }
    char c = 0;
    if (::read(fd, &c, 1) != 1 || c == '\n') {
      return line;
    }
    line.push_back(c);
  }
  return std::nullopt;
}

}  // namespace

bool stdin_is_terminal() noexcept {
  return ::isatty(STDIN_FILENO) == 1;
}

bool stderr_is_terminal() noexcept {
  return ::isatty(STDERR_FILENO) == 1;
}

std::string read_secret(const std::string& prompt, std::stop_token stop) {
  const UniqueFd tty(::open("/dev/tty", O_RDWR | O_CLOEXEC));  // NOLINT(*-vararg)
  if (!tty.valid()) {
    throw VaultError(errno_message("cannot open the terminal"));
  }
  std::optional<std::string> line;
  {
    // Echo goes off before the prompt shows, so nothing typed after it is echoed or flushed.
    const HiddenInput hidden(tty.get());
    say(tty.get(), prompt);
    line = read_line(tty.get(), stop);
  }
  say(tty.get(), "\n");
  if (!line) {
    throw CancelledError();
  }
  if (!line->empty() && line->back() == '\r') {
    line->pop_back();
  }
  return std::move(*line);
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
