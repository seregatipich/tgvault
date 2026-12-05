#include <atomic>
#include <chrono>
#include <cstddef>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include <tgvault/concurrency.hpp>
#include <tgvault/errors.hpp>

#include "fixtures.hpp"

namespace tgvault {
namespace {

using testing::error_of;
using testing::wait_until;

/// A short poll that is expected to time out: evidence that a thread is still blocked.
constexpr std::chrono::milliseconds kStillBlocked{50};

TEST(BoundedQueue, KeepsFifoOrder) {
  BoundedQueue<int> queue(8);
  for (int i = 0; i < 5; ++i) {
    ASSERT_TRUE(queue.push(i));
  }
  for (int i = 0; i < 5; ++i) {
    EXPECT_EQ(queue.pop(), i);
  }
}

TEST(BoundedQueue, MovesMoveOnlyItems) {
  BoundedQueue<std::unique_ptr<int>> queue(1);
  ASSERT_TRUE(queue.push(std::make_unique<int>(7)));
  const std::unique_ptr<int> item = queue.pop().value_or(nullptr);
  ASSERT_NE(item, nullptr);
  EXPECT_EQ(*item, 7);
}

TEST(BoundedQueue, PushBlocksAtCapacityUntilAPop) {
  BoundedQueue<int> queue(2);
  ASSERT_TRUE(queue.push(1));
  ASSERT_TRUE(queue.push(2));
  std::atomic<bool> pushed{false};
  std::jthread pusher([&] {
    EXPECT_TRUE(queue.push(3));
    pushed = true;
  });
  EXPECT_FALSE(wait_until([&] { return pushed.load(); }, kStillBlocked));
  EXPECT_EQ(queue.pop(), 1);
  pusher.join();
  EXPECT_TRUE(pushed);
  EXPECT_EQ(queue.pop(), 2);
  EXPECT_EQ(queue.pop(), 3);
}

TEST(BoundedQueue, CapacityZeroActsAsOne) {
  BoundedQueue<int> queue(0);
  ASSERT_TRUE(queue.push(1));
  std::atomic<bool> pushed{false};
  std::jthread pusher([&] {
    EXPECT_TRUE(queue.push(2));
    pushed = true;
  });
  EXPECT_FALSE(wait_until([&] { return pushed.load(); }, kStillBlocked));
  EXPECT_EQ(queue.pop(), 1);
  pusher.join();
  EXPECT_EQ(queue.pop(), 2);
}

TEST(BoundedQueue, PopBlocksUntilAPush) {
  BoundedQueue<int> queue(1);
  std::optional<int> popped;
  std::jthread popper([&] { popped = queue.pop(); });
  ASSERT_TRUE(queue.push(42));
  popper.join();
  EXPECT_EQ(popped, 42);
}

TEST(BoundedQueue, CloseWakesABlockedPusherWhichDropsItsItem) {
  BoundedQueue<int> queue(1);
  ASSERT_TRUE(queue.push(1));
  std::optional<bool> result;
  std::jthread pusher([&] { result = queue.push(2); });
  queue.close();
  pusher.join();
  EXPECT_EQ(result, false);
  EXPECT_EQ(queue.pop(), 1);
  EXPECT_EQ(queue.pop(), std::nullopt);
}

TEST(BoundedQueue, CloseWakesABlockedPopper) {
  BoundedQueue<int> queue(1);
  std::optional<int> popped{-1};
  std::jthread popper([&] { popped = queue.pop(); });
  queue.close();
  popper.join();
  EXPECT_EQ(popped, std::nullopt);
}

TEST(BoundedQueue, PopsDrainRemainingItemsAfterClose) {
  BoundedQueue<int> queue(4);
  ASSERT_TRUE(queue.push(1));
  ASSERT_TRUE(queue.push(2));
  queue.close();
  queue.close();
  EXPECT_FALSE(queue.push(3));
  EXPECT_EQ(queue.pop(), 1);
  EXPECT_EQ(queue.pop(), 2);
  EXPECT_EQ(queue.pop(), std::nullopt);
  EXPECT_EQ(queue.pop(), std::nullopt);
}

TEST(BoundedQueue, DeliversEveryItemOnceAcrossThreads) {
  constexpr int kPerProducer = 500;
  BoundedQueue<int> queue(3);
  std::vector<int> seen;
  std::mutex seen_mutex;
  {
    std::vector<std::jthread> consumers;
    consumers.reserve(3);
    for (int c = 0; c < 3; ++c) {
      consumers.emplace_back([&] {
        while (const std::optional<int> item = queue.pop()) {
          const std::scoped_lock lock(seen_mutex);
          seen.push_back(*item);
        }
      });
    }
    {
      std::vector<std::jthread> producers;
      producers.reserve(2);
      for (int p = 0; p < 2; ++p) {
        producers.emplace_back([&queue, p] {
          for (int i = 0; i < kPerProducer; ++i) {
            EXPECT_TRUE(queue.push((p * kPerProducer) + i));
          }
        });
      }
    }
    queue.close();
  }
  const std::multiset<int> unique(seen.begin(), seen.end());
  ASSERT_EQ(seen.size(), 2U * kPerProducer);
  for (int i = 0; i < 2 * kPerProducer; ++i) {
    EXPECT_EQ(unique.count(i), 1U) << i;
  }
}

std::exception_ptr error(const std::string& message) {
  return std::make_exception_ptr(std::runtime_error(message));
}

TEST(FailureLatch, NoStopAndNoErrorRethrowReturns) {
  const FailureLatch latch(std::stop_token{});
  EXPECT_FALSE(latch.stopped());
  EXPECT_FALSE(latch.token().stop_requested());
  EXPECT_NO_THROW(latch.rethrow());
}

TEST(FailureLatch, KeepsTheFirstErrorAndRequestsStop) {
  FailureLatch latch(std::stop_token{});
  const std::stop_token token = latch.token();
  latch.fail(error("first"));
  latch.fail(error("second"));
  EXPECT_TRUE(latch.stopped());
  EXPECT_TRUE(token.stop_requested());
  EXPECT_EQ(error_of<std::runtime_error>([&] { latch.rethrow(); }), "first");
  EXPECT_EQ(error_of<std::runtime_error>([&] { latch.rethrow(); }), "first");
}

TEST(FailureLatch, ErrorWinsOverAnOuterStop) {
  const std::stop_source outer;
  FailureLatch latch(outer.get_token());
  latch.fail(error("disk full"));
  outer.request_stop();
  EXPECT_EQ(error_of<std::runtime_error>([&] { latch.rethrow(); }), "disk full");
}

TEST(FailureLatch, OuterStopWithoutErrorThrowsCancelled) {
  const std::stop_source outer;
  const FailureLatch latch(outer.get_token());
  EXPECT_FALSE(latch.stopped());
  outer.request_stop();
  EXPECT_TRUE(latch.stopped());
  EXPECT_TRUE(latch.token().stop_requested());
  EXPECT_EQ(error_of<CancelledError>([&] { latch.rethrow(); }), "interrupted");
}

TEST(FailureLatch, OuterTokenStoppedBeforehandStopsTheGroup) {
  const std::stop_source outer;
  outer.request_stop();
  const FailureLatch latch(outer.get_token());
  EXPECT_TRUE(latch.stopped());
  EXPECT_THROW(latch.rethrow(), CancelledError);
}

TEST(FailureLatch, StopOfTheGroupDoesNotStopTheOuterToken) {
  const std::stop_source outer;
  FailureLatch latch(outer.get_token());
  latch.fail(error("x"));
  EXPECT_FALSE(outer.stop_requested());
}

TEST(FailureLatch, GuardCapturesAnException) {
  FailureLatch latch(std::stop_token{});
  latch.guard([] { throw VaultError("upload failed"); });
  EXPECT_TRUE(latch.stopped());
  EXPECT_EQ(error_of<VaultError>([&] { latch.rethrow(); }), "upload failed");
}

TEST(FailureLatch, GuardCapturesANonStandardException) {
  FailureLatch latch(std::stop_token{});
  latch.guard([] { throw 42; });
  EXPECT_TRUE(latch.stopped());
  EXPECT_THROW(latch.rethrow(), int);
}

TEST(FailureLatch, GuardRunsABodyThatSucceeds) {
  FailureLatch latch(std::stop_token{});
  bool ran = false;
  latch.guard([&] { ran = true; });
  EXPECT_TRUE(ran);
  EXPECT_FALSE(latch.stopped());
  EXPECT_NO_THROW(latch.rethrow());
}

TEST(FailureLatch, KeepsOneOfManyConcurrentErrors) {
  FailureLatch latch(std::stop_token{});
  {
    std::vector<std::jthread> threads;
    threads.reserve(8);
    for (int t = 0; t < 8; ++t) {
      threads.emplace_back([&latch, t] { latch.guard([t] { throw std::runtime_error(std::to_string(t)); }); });
    }
  }
  const std::string message = error_of<std::runtime_error>([&] { latch.rethrow(); });
  EXPECT_EQ(error_of<std::runtime_error>([&] { latch.rethrow(); }), message);
  EXPECT_EQ(message.size(), 1U);
}

TEST(ParallelFor, RunsEveryIndexExactlyOnceOverSeveralThreads) {
  constexpr std::size_t kCount = 1000;
  constexpr unsigned kThreads = 4;
  std::vector<std::atomic<int>> runs(kCount);
  std::atomic<unsigned> entered{0};
  std::set<std::thread::id> workers;
  std::mutex workers_mutex;
  parallel_for(kCount, kThreads, std::stop_token{}, [&](std::size_t i) {
    ++runs[i];
    {
      const std::scoped_lock lock(workers_mutex);
      workers.insert(std::this_thread::get_id());
    }
    // The first index of each thread waits for the others, so all threads take part.
    if (i < kThreads) {
      ++entered;
      EXPECT_TRUE(wait_until([&] { return entered.load() == kThreads; }));
    }
  });
  for (std::size_t i = 0; i < kCount; ++i) {
    EXPECT_EQ(runs[i].load(), 1) << i;
  }
  EXPECT_EQ(workers.size(), kThreads);
}

TEST(ParallelFor, ZeroCountRunsNothing) {
  std::atomic<int> runs{0};
  parallel_for(0, 4, std::stop_token{}, [&](std::size_t) { ++runs; });
  EXPECT_EQ(runs.load(), 0);
}

TEST(ParallelFor, ZeroThreadsRunsOnTheCaller) {
  std::vector<std::size_t> order;
  std::set<std::thread::id> workers;
  parallel_for(5, 0, std::stop_token{}, [&](std::size_t i) {
    order.push_back(i);
    workers.insert(std::this_thread::get_id());
  });
  EXPECT_EQ(order, (std::vector<std::size_t>{0, 1, 2, 3, 4}));
  EXPECT_EQ(workers, std::set<std::thread::id>{std::this_thread::get_id()});
}

TEST(ParallelFor, MoreThreadsThanIndicesRunsEachOnce) {
  std::vector<std::atomic<int>> runs(3);
  parallel_for(3, 16, std::stop_token{}, [&](std::size_t i) { ++runs[i]; });
  for (const std::atomic<int>& count : runs) {
    EXPECT_EQ(count.load(), 1);
  }
}

TEST(ParallelFor, RethrowsAndStopsHandingOutIndicesAfterAFailure) {
  std::vector<std::size_t> ran;
  EXPECT_EQ(error_of<VaultError>([&] {
              parallel_for(100, 1, std::stop_token{}, [&](std::size_t i) {
                ran.push_back(i);
                if (i == 3) {
                  throw VaultError("index 3 failed");
                }
              });
            }),
            "index 3 failed");
  EXPECT_EQ(ran, (std::vector<std::size_t>{0, 1, 2, 3}));
}

TEST(ParallelFor, RethrowsTheFailureOfAnotherThread) {
  constexpr unsigned kThreads = 4;
  std::atomic<unsigned> entered{0};
  EXPECT_EQ(error_of<VaultError>([&] {
              parallel_for(1000, kThreads, std::stop_token{}, [&](std::size_t i) {
                if (i < kThreads) {
                  ++entered;
                  EXPECT_TRUE(wait_until([&] { return entered.load() == kThreads; }));
                }
                if (i == 2) {
                  throw VaultError("worker failed");
                }
              });
            }),
            "worker failed");
}

TEST(ParallelFor, ThrowsCancelledWhenStoppedBeforeStart) {
  const std::stop_source source;
  source.request_stop();
  std::atomic<int> runs{0};
  EXPECT_THROW(parallel_for(10, 4, source.get_token(), [&](std::size_t) { ++runs; }), CancelledError);
  EXPECT_EQ(runs.load(), 0);
}

TEST(ParallelFor, ThrowsCancelledAndStopsHandingOutIndicesWhenStopped) {
  const std::stop_source source;
  std::vector<std::size_t> ran;
  EXPECT_THROW(parallel_for(100, 1, source.get_token(),
                            [&](std::size_t i) {
                              ran.push_back(i);
                              if (i == 4) {
                                source.request_stop();
                              }
                            }),
               CancelledError);
  EXPECT_EQ(ran, (std::vector<std::size_t>{0, 1, 2, 3, 4}));
}

TEST(ParallelFor, StopReachesEveryThread) {
  constexpr unsigned kThreads = 4;
  const std::stop_source source;
  std::atomic<unsigned> entered{0};
  std::atomic<bool> stopped{false};
  std::atomic<int> runs{0};
  EXPECT_THROW(parallel_for(1000, kThreads, source.get_token(),
                            [&](std::size_t i) {
                              ++runs;
                              if (i < kThreads) {
                                // Every thread holds its first index until request_stop()
                                // returned, which runs the group's stop callback first, so no
                                // thread can take a further index before the group is stopped.
                                if (++entered == kThreads) {
                                  source.request_stop();
                                  stopped = true;
                                }
                                EXPECT_TRUE(wait_until([&] { return stopped.load(); }));
                              }
                            }),
               CancelledError);
  EXPECT_EQ(runs.load(), static_cast<int>(kThreads));
}

}  // namespace
}  // namespace tgvault
