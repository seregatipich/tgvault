#include <atomic>
#include <chrono>
#include <stop_token>
#include <thread>

#include <gtest/gtest.h>

#include <tgvault/errors.hpp>
#include <tgvault/pacer.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using std::chrono::milliseconds;
using Clock = std::chrono::steady_clock;

// Timing is the behaviour here, so the bounds are wide: lower bounds are exact (a wait never
// ends early), upper bounds leave seconds for a loaded machine.
constexpr milliseconds kSlack{3000};
constexpr milliseconds kLong{60'000};

template <typename Action>
milliseconds time_of(const Action& action) {
  const Clock::time_point start = Clock::now();
  action();
  return std::chrono::duration_cast<milliseconds>(Clock::now() - start);
}

/// Requests a stop on `source` from another thread once `waiting` is set and a moment passed,
/// so the stop usually lands while the caller waits; both orders must behave the same.
std::jthread stop_soon(const std::stop_source& source, const std::atomic<bool>& waiting) {
  return std::jthread([&source, &waiting] {
    ASSERT_TRUE(testing::wait_until([&] { return waiting.load(); }));
    std::this_thread::sleep_for(milliseconds(20));
    source.request_stop();
  });
}

TEST(SleepFor, WaitsAboutTheGivenTime) {
  const milliseconds took = time_of([] { sleep_for(milliseconds(100), std::stop_token{}); });
  EXPECT_GE(took, milliseconds(100));
  EXPECT_LT(took, milliseconds(100) + kSlack);
}

TEST(SleepFor, ThrowsAtOnceWhenAlreadyStopped) {
  const std::stop_source source;
  source.request_stop();
  const milliseconds took = time_of([&] { EXPECT_THROW(sleep_for(kLong, source.get_token()), CancelledError); });
  EXPECT_LT(took, kSlack);
}

TEST(SleepFor, ThrowsPromptlyWhenStoppedWhileSleeping) {
  const std::stop_source source;
  std::atomic<bool> waiting{false};
  const std::jthread stopper = stop_soon(source, waiting);
  const milliseconds took = time_of([&] {
    waiting = true;
    EXPECT_THROW(sleep_for(kLong, source.get_token()), CancelledError);
  });
  EXPECT_LT(took, kSlack);
}

TEST(SleepFor, ZeroDelayReturns) {
  EXPECT_NO_THROW(sleep_for(milliseconds(0), std::stop_token{}));
}

TEST(Pacer, LetsTheBurstThroughAtOnceThenPacesAtTheRate) {
  // rate 4/s, burst 3: acquire n (1-based) may start at (n - 3) / 4 s, so the 7th at 1 s.
  Pacer pacer(4, 3);
  const Clock::time_point start = Clock::now();
  for (int i = 0; i < 3; ++i) {
    pacer.acquire(std::stop_token{});
  }
  EXPECT_LT(Clock::now() - start, milliseconds(250));
  for (int i = 0; i < 4; ++i) {
    pacer.acquire(std::stop_token{});
  }
  const Clock::duration took = Clock::now() - start;
  EXPECT_GE(took, milliseconds(990));
  EXPECT_LT(took, milliseconds(1000) + kSlack);
}

TEST(Pacer, BurstBelowOneStillLetsOneThrough) {
  Pacer pacer(0.01, 0);
  const milliseconds took = time_of([&] { pacer.acquire(std::stop_token{}); });
  EXPECT_LT(took, kSlack);
}

TEST(Pacer, RefillsAfterAQuietPeriod) {
  Pacer pacer(4, 2);
  pacer.acquire(std::stop_token{});
  pacer.acquire(std::stop_token{});
  sleep_for(milliseconds(600), std::stop_token{});
  // 600 ms at 4/s refilled the bucket to its cap of 2, so two more go through at once; an empty
  // bucket would make them wait 250 ms each.
  const milliseconds took = time_of([&] {
    pacer.acquire(std::stop_token{});
    pacer.acquire(std::stop_token{});
  });
  EXPECT_LT(took, milliseconds(200));
}

TEST(Pacer, RateZeroNeverWaits) {
  Pacer pacer(0, 1);
  const milliseconds took = time_of([&] {
    for (int i = 0; i < 10'000; ++i) {
      pacer.acquire(std::stop_token{});
    }
  });
  EXPECT_LT(took, kSlack);
}

TEST(Pacer, HoldDelaysTheNextAcquire) {
  Pacer pacer(100, 10);
  pacer.hold(milliseconds(200));
  const milliseconds took = time_of([&] { pacer.acquire(std::stop_token{}); });
  EXPECT_GE(took, milliseconds(190));
  EXPECT_LT(took, milliseconds(200) + kSlack);
}

TEST(Pacer, HoldAppliesWithRateZero) {
  Pacer pacer(0, 1);
  pacer.hold(milliseconds(200));
  const milliseconds took = time_of([&] { pacer.acquire(std::stop_token{}); });
  EXPECT_GE(took, milliseconds(190));
  EXPECT_LT(took, milliseconds(200) + kSlack);
}

TEST(Pacer, ShorterHoldDoesNotCutALongerOne) {
  Pacer pacer(0, 1);
  pacer.hold(milliseconds(300));
  pacer.hold(milliseconds(1));
  const milliseconds took = time_of([&] { pacer.acquire(std::stop_token{}); });
  EXPECT_GE(took, milliseconds(290));
}

TEST(Pacer, AcquireThrowsWhenAlreadyStopped) {
  Pacer pacer(0, 1);
  const std::stop_source source;
  source.request_stop();
  EXPECT_THROW(pacer.acquire(source.get_token()), CancelledError);
}

TEST(Pacer, AcquireThrowsWhenStoppedDuringAHold) {
  Pacer pacer(0, 1);
  pacer.hold(kLong);
  const std::stop_source source;
  std::atomic<bool> waiting{false};
  const std::jthread stopper = stop_soon(source, waiting);
  const milliseconds took = time_of([&] {
    waiting = true;
    EXPECT_THROW(pacer.acquire(source.get_token()), CancelledError);
  });
  EXPECT_LT(took, kSlack);
}

TEST(Pacer, AcquireThrowsWhenStoppedWhileWaitingForAToken) {
  Pacer pacer(0.001, 1);
  pacer.acquire(std::stop_token{});
  const std::stop_source source;
  std::atomic<bool> waiting{false};
  const std::jthread stopper = stop_soon(source, waiting);
  const milliseconds took = time_of([&] {
    waiting = true;
    EXPECT_THROW(pacer.acquire(source.get_token()), CancelledError);
  });
  EXPECT_LT(took, kSlack);
}

TEST(Pacer, SharesTokensBetweenThreads) {
  // rate 10/s, burst 2: 6 acquires over 3 threads need (6 - 2) / 10 s = 400 ms at least.
  Pacer pacer(10, 2);
  const milliseconds took = time_of([&] {
    const std::jthread first([&] {
      pacer.acquire(std::stop_token{});
      pacer.acquire(std::stop_token{});
    });
    const std::jthread second([&] {
      pacer.acquire(std::stop_token{});
      pacer.acquire(std::stop_token{});
    });
    pacer.acquire(std::stop_token{});
    pacer.acquire(std::stop_token{});
  });
  EXPECT_GE(took, milliseconds(390));
  EXPECT_LT(took, milliseconds(400) + kSlack);
}

}  // namespace
}  // namespace tgvault
