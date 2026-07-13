cmake_minimum_required(VERSION 3.14)
project(permitcore-sdk VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Library ───────────────────────────────────────────────────────────────────

add_library(permitcore
    src/permit_client.cpp
)

target_include_directories(permitcore PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

find_package(CURL REQUIRED)
target_link_libraries(permitcore PUBLIC CURL::libcurl)

# OpenSSL is used directly for offline activation token verification (ECDSA P-256 /
# SHA-256, see permit_client.cpp). This is very likely already present transitively via
# libcurl's own OpenSSL linkage on most systems, but declaring it explicitly here makes
# it a direct SDK dependency rather than an accidental one, and keeps the build working
# on systems where curl is linked against a different TLS backend (e.g. Schannel/LibreSSL).
find_package(OpenSSL REQUIRED)
target_link_libraries(permitcore PUBLIC OpenSSL::SSL OpenSSL::Crypto)

# ── Example ───────────────────────────────────────────────────────────────────

add_executable(example_validate examples/validate_example.cpp)
target_link_libraries(example_validate PRIVATE permitcore)

# ── Install ───────────────────────────────────────────────────────────────────

install(TARGETS permitcore EXPORT permitcoreTargets
    LIBRARY  DESTINATION lib
    ARCHIVE  DESTINATION lib
    RUNTIME  DESTINATION bin
)
install(DIRECTORY include/ DESTINATION include)
