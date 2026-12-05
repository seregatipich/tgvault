#pragma once

#include <stop_token>

#include <tgvault/config.hpp>

#include "args.hpp"

namespace tgvault::cli {

/// Runs a parsed vault or chats command, printing its results on stdout.
/// @return 0, or 1 when `put` could not store some files (they are reported on stderr).
/// Throws VaultError (CancelledError when `stop` is requested) for anything that failed.
int run(const Command& command, const Settings& settings, std::stop_token stop);

}  // namespace tgvault::cli
