#pragma once

// An in-memory Telegram chat for engine tests. It implements Transport like the Bot API does
// (immutable files with ids, editable messages, a pin stack, size limits), and lets a test
// count, slow down and hook calls, inject failures, post foreign messages and damage documents.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <tgvault/bytes.hpp>
#include <tgvault/errors.hpp>
#include <tgvault/pacer.hpp>
#include <tgvault/transport.hpp>

namespace tgvault::testing {

/// The Transport methods a test can count, slow down or make fail.
enum class Call : std::uint8_t { kSend, kReplace, kPinned, kPin, kDelete, kFetch };

/// How an injected failure behaves.
enum class Fault : std::uint8_t {
  kRefuse,     ///< Throws VaultError before the call has any effect.
  kLoseReply,  ///< The call takes effect, then throws VaultError, like a reply lost on the way back.
};

/// A message of the fake chat.
struct FakeMessage {
  std::int64_t id = 0;
  std::string file_name;  ///< Empty for a text message.
  std::string file_id;    ///< Empty for a text message; a new one after every edit.
  std::string caption;
  Bytes data;
};

/// Thread-safe in-memory chat. Message ids start at 100 and grow by one per message.
/// Files outlive edits and deleted messages, as on Telegram: an old file_id still downloads.
class FakeTransport final : public Transport {
 public:
  static constexpr std::uint64_t kDefaultLimit = std::uint64_t{1} << 20U;
  static constexpr std::size_t kMaxCaption = 1024;

  explicit FakeTransport(std::uint64_t document_limit = kDefaultLimit) : limit_(document_limit) {}

  [[nodiscard]] std::uint64_t document_limit() const override { return limit_; }

  Document send_document(std::string_view file_name, ByteView data, std::string_view caption,
                         std::stop_token stop) override {
    return call(Call::kSend, stop, [&] {
      check_upload(file_name, data, caption);
      const std::int64_t id = next_message_++;
      messages_[id] = FakeMessage{id, std::string(file_name), add_file(data), std::string(caption), {}};
      return document_of(messages_.at(id));
    });
  }

  Document replace_document(std::int64_t message_id, std::string_view file_name, ByteView data,
                            std::string_view caption, std::stop_token stop) override {
    return call(Call::kReplace, stop, [&] {
      check_upload(file_name, data, caption);
      const auto found = messages_.find(message_id);
      if (found == messages_.end() || found->second.file_id.empty()) {
        throw VaultError("Bad Request: message to edit not found");
      }
      found->second.file_name = file_name;
      found->second.file_id = add_file(data);
      found->second.caption = caption;
      return document_of(found->second);
    });
  }

  std::optional<Document> pinned_document(std::stop_token stop) override {
    return call(Call::kPinned, stop, [&]() -> std::optional<Document> {
      if (pins_.empty()) {
        return std::nullopt;
      }
      return document_of(messages_.at(pins_.back()));
    });
  }

  void pin(std::int64_t message_id, std::stop_token stop) override {
    call(Call::kPin, stop, [&] {
      if (!messages_.contains(message_id)) {
        throw VaultError("Bad Request: message to pin not found");
      }
      std::erase(pins_, message_id);
      pins_.push_back(message_id);
      return true;
    });
  }

  bool delete_messages(std::span<const std::int64_t> message_ids, std::stop_token stop) override {
    return call(Call::kDelete, stop, [&] {
      if (message_ids.size() > 100) {
        throw VaultError("Bad Request: too many messages to delete");
      }
      if (refuse_deletes_) {
        return false;
      }
      for (const std::int64_t id : message_ids) {
        if (messages_.erase(id) > 0) {
          deleted_.push_back(id);
          std::erase(pins_, id);
        }
      }
      return true;
    });
  }

  Bytes fetch(std::string_view file_id, std::uint64_t size, std::uint64_t offset, std::uint64_t length,
              std::stop_token stop) override {
    return call(Call::kFetch, stop, [&] {
      const auto found = files_.find(file_id);
      if (found == files_.end()) {
        throw VaultError("Bad Request: wrong file_id");
      }
      const Bytes& file = found->second;
      if (size != file.size()) {
        throw VaultError("fetch was given size " + std::to_string(size) + " for a file of " +
                         std::to_string(file.size()) + " bytes");
      }
      if (offset > size || length > size - offset) {
        throw VaultError("fetch range is outside the file");
      }
      fetched_bytes_ += length;
      const auto begin = file.begin() + static_cast<std::ptrdiff_t>(offset);
      return Bytes(begin, begin + static_cast<std::ptrdiff_t>(length));
    });
  }

  // Test controls. Each is thread-safe.

  /// Makes the call of kind `call` that comes after `after` more calls of that kind fail, once.
  void fail(Call call, std::size_t after = 0, Fault fault = Fault::kRefuse) {
    const std::scoped_lock lock(mutex_);
    faults_.push_back({call, after, fault, false});
  }

  /// Makes every later call of kind `call` fail until heal().
  void fail_always(Call call, Fault fault = Fault::kRefuse) {
    const std::scoped_lock lock(mutex_);
    faults_.push_back({call, 0, fault, true});
  }

  /// Drops every armed failure.
  void heal() {
    const std::scoped_lock lock(mutex_);
    faults_.clear();
  }

  /// Runs `hook(n)` at the start of the n-th call (from 1) of kind `call`, on the caller's
  /// thread, outside the chat's lock and before the call's delay and faults: a test can hold a
  /// call there until something else happened, or act at an exact point of a run. Replaces the
  /// earlier hook of that kind; an empty function removes it.
  void set_hook(Call call, std::function<void(std::size_t)> hook) {
    const std::scoped_lock lock(mutex_);
    hooks_.at(index(call)) = std::move(hook);
  }

  /// Delays every later call of kind `call` (stop requests still end the wait).
  void set_delay(Call call, std::chrono::milliseconds delay) {
    const std::scoped_lock lock(mutex_);
    delays_.at(index(call)) = delay;
  }

  /// Makes delete_messages answer false and keep the messages, like Telegram does for
  /// messages older than 48 hours.
  void refuse_deletes(bool refuse) {
    const std::scoped_lock lock(mutex_);
    refuse_deletes_ = refuse;
  }

  /// Posts a message as another chat member would: a document when `file_name` is not
  /// empty, else a text. Pins it when `pin` is true. @return Its message id.
  std::int64_t post(std::string_view file_name, ByteView data, bool pin) {
    const std::scoped_lock lock(mutex_);
    const std::int64_t id = next_message_++;
    messages_[id] =
        FakeMessage{id, std::string(file_name), file_name.empty() ? std::string() : add_file(data), std::string(), {}};
    if (pin) {
      pins_.push_back(id);
    }
    return id;
  }

  /// Unpins `message_id`; the message pinned before it becomes the pinned one again.
  void unpin(std::int64_t message_id) {
    const std::scoped_lock lock(mutex_);
    std::erase(pins_, message_id);
  }

  /// Flips one bit of the current file of `message_id` in place (same file_id), like damage
  /// on the server. Cached copies of the file are not affected.
  void damage(std::int64_t message_id, std::size_t offset) {
    const std::scoped_lock lock(mutex_);
    std::uint8_t& byte = files_.at(messages_.at(message_id).file_id).at(offset);
    byte = static_cast<std::uint8_t>(byte ^ 0x01U);
  }

  /// Gives `message_id` new content as a new file, like an edit by another bot.
  void overwrite(std::int64_t message_id, ByteView data) {
    const std::scoped_lock lock(mutex_);
    messages_.at(message_id).file_id = add_file(data);
  }

  /// Makes `message_id` show the existing file `file_id` again, like an edit back to an earlier
  /// upload, or Telegram serving a stale view of an edited message.
  void point_at(std::int64_t message_id, const std::string& file_id) {
    const std::scoped_lock lock(mutex_);
    if (!files_.contains(file_id)) {
      throw std::invalid_argument("no file " + file_id);
    }
    messages_.at(message_id).file_id = file_id;
  }

  /// Every message still in the chat, by id, with the current content of its file.
  [[nodiscard]] std::vector<FakeMessage> messages() const {
    const std::scoped_lock lock(mutex_);
    std::vector<FakeMessage> out;
    out.reserve(messages_.size());
    for (const auto& [id, message] : messages_) {
      out.push_back(with_data(message));
    }
    return out;
  }

  /// The messages whose document name starts with `prefix`, by id.
  [[nodiscard]] std::vector<FakeMessage> documents_named(std::string_view prefix) const {
    std::vector<FakeMessage> out = messages();
    std::erase_if(out, [&](const FakeMessage& message) {
      return message.file_id.empty() || !message.file_name.starts_with(prefix);
    });
    return out;
  }

  /// The message `message_id`, if it is still in the chat.
  [[nodiscard]] std::optional<FakeMessage> message(std::int64_t message_id) const {
    const std::scoped_lock lock(mutex_);
    const auto found = messages_.find(message_id);
    return found == messages_.end() ? std::nullopt : std::optional(with_data(found->second));
  }

  /// The id of the chat's latest pinned message.
  [[nodiscard]] std::optional<std::int64_t> pinned_id() const {
    const std::scoped_lock lock(mutex_);
    return pins_.empty() ? std::nullopt : std::optional(pins_.back());
  }

  /// Ids removed by delete_messages, in order.
  [[nodiscard]] std::vector<std::int64_t> deleted() const {
    const std::scoped_lock lock(mutex_);
    return deleted_;
  }

  /// Calls of kind `call` since construction or reset_counters(), failed ones included.
  [[nodiscard]] std::size_t calls(Call call) const {
    const std::scoped_lock lock(mutex_);
    return calls_.at(index(call));
  }

  /// Calls of kind `call` that took effect; a lost reply counts, a refused call does not.
  [[nodiscard]] std::size_t applied(Call call) const {
    const std::scoped_lock lock(mutex_);
    return applied_.at(index(call));
  }

  /// The most calls of kind `call` that ran at the same time.
  [[nodiscard]] std::size_t max_in_flight(Call call) const {
    const std::scoped_lock lock(mutex_);
    return max_in_flight_.at(index(call));
  }

  /// Bytes returned by fetch.
  [[nodiscard]] std::uint64_t fetched_bytes() const {
    const std::scoped_lock lock(mutex_);
    return fetched_bytes_;
  }

  /// Zeroes the call, concurrency and fetched-byte counters.
  void reset_counters() {
    const std::scoped_lock lock(mutex_);
    calls_.fill(0);
    applied_.fill(0);
    max_in_flight_.fill(0);
    fetched_bytes_ = 0;
  }

 private:
  static constexpr std::size_t kCalls = 6;

  struct ArmedFault {
    Call call;
    std::size_t countdown;  ///< Calls of this kind to let through first.
    Fault fault;
    bool sticky;  ///< Keeps failing until heal().
  };

  /// Marks a call in flight for as long as it lives.
  class Flight {
   public:
    Flight(FakeTransport& fake, std::size_t slot) : fake_(&fake), slot_(slot), number_(fake.enter(slot)) {}
    Flight(const Flight&) = delete;
    Flight(Flight&&) = delete;
    Flight& operator=(const Flight&) = delete;
    Flight& operator=(Flight&&) = delete;
    ~Flight() {
      const std::scoped_lock lock(fake_->mutex_);
      --fake_->in_flight_.at(slot_);
    }

    /// This call's number among the calls of its kind, from 1.
    [[nodiscard]] std::size_t number() const noexcept { return number_; }

   private:
    FakeTransport* fake_;
    std::size_t slot_;
    std::size_t number_;
  };

  /// Counts a call in slot `slot` as started and in flight. @return Its number, from 1.
  std::size_t enter(std::size_t slot) {
    const std::scoped_lock lock(mutex_);
    const std::size_t now = ++in_flight_.at(slot);
    max_in_flight_.at(slot) = std::max(max_in_flight_.at(slot), now);
    return ++calls_.at(slot);
  }

  static constexpr std::size_t index(Call call) noexcept { return static_cast<std::size_t>(call); }

  /// Runs `body` under the lock as call `kind`: counts it, runs its hook, waits out its delay
  /// outside the lock and applies the first armed fault that is due.
  template <typename Body>
  std::invoke_result_t<Body> call(Call kind, const std::stop_token& stop, Body&& body) {
    if (stop.stop_requested()) {
      throw CancelledError();
    }
    const Flight flight(*this, index(kind));
    std::function<void(std::size_t)> hook;
    {
      const std::scoped_lock lock(mutex_);
      hook = hooks_.at(index(kind));
    }
    if (hook) {
      hook(flight.number());
    }
    std::optional<Fault> fault;
    std::chrono::milliseconds delay{};
    {
      const std::scoped_lock lock(mutex_);
      fault = due_fault(kind);
      delay = delays_.at(index(kind));
    }
    if (delay.count() > 0) {
      sleep_for(delay, stop);
    }
    if (fault == Fault::kRefuse) {
      throw VaultError("injected failure");
    }
    auto result = [&] {
      const std::scoped_lock lock(mutex_);
      auto value = std::forward<Body>(body)();
      ++applied_.at(index(kind));
      return value;
    }();
    if (fault == Fault::kLoseReply) {
      throw VaultError("injected failure after the call took effect");
    }
    return result;
  }

  /// The fault to apply to this call of kind `kind`, if one is due; counts the others down.
  std::optional<Fault> due_fault(Call kind) {
    std::optional<Fault> due;
    for (auto it = faults_.begin(); it != faults_.end();) {
      const bool matches = it->call == kind;
      if (matches && it->countdown > 0) {
        --it->countdown;
      } else if (matches && !due) {
        due = it->fault;
        if (!it->sticky) {
          it = faults_.erase(it);
          continue;
        }
      }
      ++it;
    }
    return due;
  }

  void check_upload(std::string_view file_name, ByteView data, std::string_view caption) const {
    if (file_name.empty()) {
      throw VaultError("Bad Request: a document needs a file name");
    }
    if (data.size() > limit_) {
      throw VaultError("Request Entity Too Large: a document of " + std::to_string(data.size()) + " bytes");
    }
    if (caption.size() > kMaxCaption) {
      throw VaultError("Bad Request: message caption is too long");
    }
  }

  std::string add_file(ByteView data) {
    std::string id = "file-" + std::to_string(next_file_++);
    files_.emplace(id, Bytes(data.begin(), data.end()));
    return id;
  }

  [[nodiscard]] Document document_of(const FakeMessage& message) const {
    if (message.file_id.empty()) {
      return {message.id, {}, {}, 0, {}};
    }
    return {message.id, message.file_id, "unique-" + message.file_id, files_.at(message.file_id).size(),
            message.file_name};
  }

  [[nodiscard]] FakeMessage with_data(const FakeMessage& message) const {
    FakeMessage out = message;
    if (!out.file_id.empty()) {
      out.data = files_.at(out.file_id);
    }
    return out;
  }

  const std::uint64_t limit_;
  mutable std::mutex mutex_;
  std::map<std::int64_t, FakeMessage> messages_;
  std::map<std::string, Bytes, std::less<>> files_;
  std::vector<std::int64_t> pins_;  ///< Oldest first; the last one is the pinned message.
  std::vector<std::int64_t> deleted_;
  std::vector<ArmedFault> faults_;
  std::array<std::chrono::milliseconds, kCalls> delays_{};
  std::array<std::function<void(std::size_t)>, kCalls> hooks_{};
  std::array<std::size_t, kCalls> calls_{};
  std::array<std::size_t, kCalls> applied_{};
  std::array<std::size_t, kCalls> in_flight_{};
  std::array<std::size_t, kCalls> max_in_flight_{};
  std::uint64_t fetched_bytes_ = 0;
  std::int64_t next_message_ = 100;
  std::uint64_t next_file_ = 1;
  bool refuse_deletes_ = false;
};

}  // namespace tgvault::testing
