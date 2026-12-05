#pragma once

#include <stdexcept>
#include <string>

namespace tgvault {

/// Any failure the user should see as a one-line message: bad input, a refused operation,
/// a Bot API error that survived the retries.
class VaultError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// Stored data failed authentication or does not parse: wrong passphrase, damage or tampering.
class IntegrityError : public VaultError {
 public:
  using VaultError::VaultError;
};

/// The operation was cancelled through its stop token (Ctrl+C).
class CancelledError : public VaultError {
 public:
  CancelledError() : VaultError("interrupted") {}
};

/// The Bot API answered a method with an error that is not worth retrying.
class TelegramError : public VaultError {
 public:
  /// @param code Telegram's error_code (an HTTP status).
  /// @param message Text for the user, usually Telegram's description.
  TelegramError(int code, const std::string& message) : VaultError(message), code_(code) {}

  /// Telegram's error_code, e.g. 400 or 413.
  [[nodiscard]] int code() const noexcept { return code_; }

 private:
  int code_;
};

}  // namespace tgvault
