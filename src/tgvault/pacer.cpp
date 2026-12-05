#include <algorithm>

#include <tgvault/errors.hpp>
#include <tgvault/pacer.hpp>

namespace tgvault {

void sleep_for(std::chrono::milliseconds delay, std::stop_token stop) {
  std::mutex mutex;
  std::condition_variable_any never;
  std::unique_lock lock(mutex);
  never.wait_for(lock, stop, delay, [] { return false; });
  if (stop.stop_requested()) {
    throw CancelledError();
  }
}

Pacer::Pacer(double rate, double burst)
    : rate_(rate), burst_(std::max(burst, 1.0)), tokens_(burst_), updated_(Clock::now()), held_until_(updated_) {}

void Pacer::acquire(std::stop_token stop) {
  std::unique_lock lock(mutex_);
  while (true) {
    if (stop.stop_requested()) {
      throw CancelledError();
    }
    const Clock::time_point now = Clock::now();
    if (now < held_until_) {
      wake_.wait_until(lock, stop, held_until_, [] { return false; });
      continue;
    }
    if (rate_ <= 0) {
      return;
    }
    const std::chrono::duration<double> elapsed = now - updated_;
    tokens_ = std::min(burst_, tokens_ + elapsed.count() * rate_);
    updated_ = now;
    if (tokens_ >= 1.0) {
      tokens_ -= 1.0;
      return;
    }
    const std::chrono::duration<double> wait((1.0 - tokens_) / rate_);
    wake_.wait_for(lock, stop, std::chrono::duration_cast<Clock::duration>(wait), [] { return false; });
  }
}

void Pacer::hold(std::chrono::milliseconds delay) {
  {
    const std::scoped_lock lock(mutex_);
    held_until_ = std::max(held_until_, Clock::now() + delay);
  }
  wake_.notify_all();
}

}  // namespace tgvault
