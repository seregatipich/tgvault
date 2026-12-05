#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stop_token>

namespace tgvault {

/// Sleeps for `delay` unless `stop` is requested first; then throws CancelledError.
void sleep_for(std::chrono::milliseconds delay, std::stop_token stop);

/// Token bucket that spaces out the messages sent to one chat.
///
/// Telegram allows about one message per second per chat with short bursts; going faster earns
/// 429 errors, and a 429 on sendDocument throws away a whole uploaded pack. Uploads therefore
/// take a token before they start: up to `burst` at once, then `rate` per second. hold() pauses
/// every sender after Telegram asked for a wait. Thread-safe.
class Pacer {
 public:
  using Clock = std::chrono::steady_clock;

  /// @param rate Messages per second; 0 disables pacing (hold() still applies).
  /// @param burst Messages that may start back to back after a quiet period (>= 1).
  Pacer(double rate, double burst);

  /// Blocks until a message may be sent. Throws CancelledError once `stop` is requested.
  void acquire(std::stop_token stop);

  /// Makes every acquire() wait until `delay` from now has passed.
  void hold(std::chrono::milliseconds delay);

 private:
  std::mutex mutex_;
  std::condition_variable_any wake_;
  double rate_;
  double burst_;
  double tokens_;
  Clock::time_point updated_;
  Clock::time_point held_until_;
};

}  // namespace tgvault
