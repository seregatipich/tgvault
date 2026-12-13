cmake_minimum_required(VERSION 3.28)
project(tgvault VERSION 3.0.0 DESCRIPTION "Encrypted, deduplicated file storage in a Telegram chat" LANGUAGES CXX)

# The code uses no C++ modules: skipping the dependency scan keeps builds lean and lets tools read
# compile_commands.json before anything is built.
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(TGVAULT_BUILD_TESTS "Build the unit tests and register the end-to-end suite" ON)
option(TGVAULT_NATIVE "Tune for the CPU of the build machine (-march=native)" OFF)
set(TGVAULT_SANITIZERS "" CACHE STRING "Comma-separated -fsanitize= list, e.g. address,undefined or thread")

find_package(Threads REQUIRED)
find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
# 7.85 brings CURLOPT_PROTOCOLS_STR.
find_package(CURL 7.85 REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(ZSTD REQUIRED IMPORTED_TARGET libzstd>=1.5)

add_library(tgvault_flags INTERFACE)
target_compile_options(tgvault_flags INTERFACE
  -Wall -Wextra -Wpedantic -Werror
  -Wconversion -Wsign-conversion -Wshadow -Wold-style-cast -Wcast-align -Wcast-qual
  -Wnon-virtual-dtor -Woverloaded-virtual -Wnull-dereference -Wdouble-promotion -Wformat=2
  -Wimplicit-fallthrough -Wmissing-declarations -Wundef
  $<$<CXX_COMPILER_ID:GNU>:-Wduplicated-cond -Wduplicated-branches -Wlogical-op>
  $<$<CXX_COMPILER_ID:Clang>:-Wshorten-64-to-32 -Wextra-semi -Wunreachable-code -Wcomma>)
# Hardening in every build: stack protector and stack clash checks, full RELRO and position
# independent executables. _FORTIFY_SOURCE needs optimization and clashes with the sanitizers,
# so only optimized builds without them get it. _GLIBCXX_ASSERTIONS is left out: it would add
# bounds checks to the inner loops of chunking and hashing.
include(CheckPIESupported)
check_pie_supported()
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
target_compile_options(tgvault_flags INTERFACE -fstack-protector-strong -fstack-clash-protection)
if(NOT TGVAULT_SANITIZERS)
  target_compile_options(tgvault_flags INTERFACE
    "$<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE;-D_FORTIFY_SOURCE=3>")
endif()
target_link_options(tgvault_flags INTERFACE "LINKER:-z,relro,-z,now")
if(TGVAULT_NATIVE)
  target_compile_options(tgvault_flags INTERFACE -march=native)
endif()
if(TGVAULT_SANITIZERS)
  target_compile_options(tgvault_flags INTERFACE
    -fsanitize=${TGVAULT_SANITIZERS} -fno-sanitize-recover=all -fno-omit-frame-pointer)
  target_link_options(tgvault_flags INTERFACE -fsanitize=${TGVAULT_SANITIZERS})
endif()

add_library(tgvault_core STATIC
  src/tgvault/bot_api.cpp
  src/tgvault/bytes.cpp
  src/tgvault/cache.cpp
  src/tgvault/catalog.cpp
  src/tgvault/chunker.cpp
  src/tgvault/compress.cpp
  src/tgvault/config.cpp
  src/tgvault/crypto.cpp
  src/tgvault/download.cpp
  src/tgvault/files.cpp
  src/tgvault/formats.cpp
  src/tgvault/http.cpp
  src/tgvault/pacer.cpp
  src/tgvault/scan.cpp
  src/tgvault/telegram.cpp
  src/tgvault/upload.cpp
  src/tgvault/vault.cpp)
target_include_directories(tgvault_core PUBLIC src)
target_link_libraries(tgvault_core
  PUBLIC Threads::Threads
  PRIVATE tgvault_flags OpenSSL::Crypto CURL::libcurl PkgConfig::ZSTD nlohmann_json::nlohmann_json)
target_compile_definitions(tgvault_core PRIVATE TGVAULT_VERSION="${PROJECT_VERSION}")

add_executable(tgvault
  src/cli/args.cpp
  src/cli/commands.cpp
  src/cli/main.cpp
  src/cli/terminal.cpp)
target_link_libraries(tgvault PRIVATE tgvault_core tgvault_flags CURL::libcurl)
target_compile_definitions(tgvault PRIVATE TGVAULT_VERSION="${PROJECT_VERSION}")
install(TARGETS tgvault RUNTIME DESTINATION bin)

find_program(CLANG_FORMAT NAMES clang-format-18 clang-format)
if(CLANG_FORMAT)
  file(GLOB_RECURSE TGVAULT_FORMAT_SOURCES CONFIGURE_DEPENDS
    ${PROJECT_SOURCE_DIR}/src/*.cpp ${PROJECT_SOURCE_DIR}/src/*.hpp
    ${PROJECT_SOURCE_DIR}/tests/*.cpp ${PROJECT_SOURCE_DIR}/tests/*.hpp)
  add_custom_target(format COMMAND ${CLANG_FORMAT} -i ${TGVAULT_FORMAT_SOURCES} VERBATIM)
  add_custom_target(format-check
    COMMAND ${CLANG_FORMAT} --dry-run --Werror ${TGVAULT_FORMAT_SOURCES} VERBATIM)
endif()

if(TGVAULT_BUILD_TESTS)
  enable_testing()
  find_package(GTest 1.12 REQUIRED)
  include(GoogleTest)
  # One executable per tests/unit/test_*.cpp, so each suite builds and runs on its own;
  # tests/unit holds the shared test doubles (header-only).
  file(GLOB TGVAULT_UNIT_TESTS CONFIGURE_DEPENDS ${PROJECT_SOURCE_DIR}/tests/unit/test_*.cpp)
  foreach(source IN LISTS TGVAULT_UNIT_TESTS)
    get_filename_component(name ${source} NAME_WE)
    add_executable(${name} ${source})
    target_include_directories(${name} PRIVATE tests/unit)
    # OpenSSL lets test_cascade check the sealed format against an independent implementation.
    target_link_libraries(${name} PRIVATE tgvault_core tgvault_flags OpenSSL::Crypto GTest::gtest_main)
    gtest_discover_tests(${name} DISCOVERY_TIMEOUT 120 PROPERTIES LABELS unit)
  endforeach()

  find_program(UV uv)
  if(UV)
    add_test(NAME e2e COMMAND ${UV} run --project ${PROJECT_SOURCE_DIR} pytest ${PROJECT_SOURCE_DIR}/tests/e2e -q)
    set_tests_properties(e2e PROPERTIES
      LABELS e2e TIMEOUT 1800 ENVIRONMENT "TGVAULT_BIN=$<TARGET_FILE:tgvault>")
  endif()
endif()
