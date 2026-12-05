#pragma once

#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace tgvault::cli {

/// Bad command-line usage; the CLI prints the message and the usage, then exits with 2.
class UsageError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// A parsed command line.
struct Command {
  std::string name;  ///< init, put, get, ls, rm, chats, help or version.
  std::vector<std::string> positionals;
  std::optional<std::string> vault_name;  ///< put --name
  bool replace = false;                   ///< put --replace
  bool overwrite = false;                 ///< get --overwrite
};

/// Parses the arguments after the program name. Throws UsageError.
Command parse_args(std::span<const std::string_view> args);

/// The full --help text.
std::string usage();

}  // namespace tgvault::cli
