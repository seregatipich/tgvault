#pragma once

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <exception>
#include <mutex>
#include <optional>
#include <stop_token>
#include <thread>
#include <utility>
#include <vector>

#include <tgvault/errors.hpp>

namespace tgvault {

/// Blocking FIFO with a capacity: the backpressure between pipeline stages, which keeps memory
/// bounded however fast the disk is compared with the network.
template <class T>
class BoundedQueue {
 public:
  explicit BoundedQueue(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

  /// Blocks while the queue is full.
  /// @return false, dropping `item`, once the queue is closed.
  bool push(T item) {
    std::unique_lock lock(mutex_);
    not_full_.wait(lock, [this] { return closed_ || items_.size() < capacity_; });
    if (closed_) {
      return false;
    }
    items_.push_back(std::move(item));
    not_empty_.notify_one();
    return true;
  }

  /// Blocks while the queue is empty.
  /// @return std::nullopt once the queue is closed and drained.
  std::optional<T> pop() {
    std::unique_lock lock(mutex_);
    not_empty_.wait(lock, [this] { return closed_ || !items_.empty(); });
    if (items_.empty()) {
      return std::nullopt;
    }
    T item = std::move(items_.front());
    items_.pop_front();
    not_full_.notify_one();
    return item;
  }

  /// Makes later pushes fail and lets pops drain what is left; wakes every waiter. Idempotent.
  void close() {
    {
      const std::scoped_lock lock(mutex_);
      closed_ = true;
    }
    not_full_.notify_all();
    not_empty_.notify_all();
  }

 private:
  std::mutex mutex_;
  std::condition_variable not_full_;
  std::condition_variable not_empty_;
  std::deque<T> items_;
  std::size_t capacity_;
  bool closed_ = false;
};

/// The first failure among a group of threads, and the stop signal that tells the others to
/// quit. A stop requested on `outer` (Ctrl+C) stops the group too.
class FailureLatch {
 public:
  explicit FailureLatch(std::stop_token outer) : link_(std::move(outer), Stopper{&stop_}) {}

  /// Records `error` unless an earlier one is recorded, and requests a stop. Thread-safe.
  void fail(std::exception_ptr error) noexcept {
    {
      const std::scoped_lock lock(mutex_);
      if (!error_) {
        error_ = std::move(error);
      }
    }
    stop_.request_stop();
  }

  [[nodiscard]] std::stop_token token() const noexcept { return stop_.get_token(); }
  [[nodiscard]] bool stopped() const noexcept { return stop_.stop_requested(); }

  /// Rethrows the recorded failure; throws CancelledError when the group was stopped without
  /// one (a stop on the outer token). Does nothing for a group that ran to completion.
  void rethrow() const {
    std::exception_ptr error;
    {
      const std::scoped_lock lock(mutex_);
      error = error_;
    }
    if (error) {
      std::rethrow_exception(error);
    }
    if (stopped()) {
      throw CancelledError();
    }
  }

  /// Runs `body`, recording any exception it throws.
  template <class F>
  void guard(F&& body) noexcept {
    try {
      std::forward<F>(body)();
    } catch (...) {
      fail(std::current_exception());
    }
  }

 private:
  struct Stopper {
    std::stop_source* source;
    void operator()() const noexcept { source->request_stop(); }
  };

  mutable std::mutex mutex_;
  std::exception_ptr error_;
  std::stop_source stop_;
  std::stop_callback<Stopper> link_;
};

/// Runs `body(i)` for i in [0, count) on up to `threads` threads and rethrows the first
/// exception; after a failure (or a stop on `stop`) the remaining indices are skipped.
template <class F>
void parallel_for(std::size_t count, unsigned threads, std::stop_token stop, const F& body) {
  FailureLatch latch(std::move(stop));
  std::atomic<std::size_t> next{0};
  auto run = [&] {
    latch.guard([&] {
      for (std::size_t i = next++; i < count && !latch.stopped(); i = next++) {
        body(i);
      }
    });
  };
  {
    std::vector<std::jthread> pool;
    const std::size_t extra = std::min<std::size_t>(count, std::max(1U, threads)) - (count == 0 ? 0 : 1);
    pool.reserve(extra);
    for (std::size_t t = 0; t < extra; ++t) {
      pool.emplace_back(run);
    }
    run();
  }
  latch.rethrow();
}

}  // namespace tgvault
