# (C) Float64 2016 MIT license

cmake_minimum_required(VERSION 3.16)
project(aperture VERSION 0.2.0
        DESCRIPTION "A fast terminal packet sniffer with a clickable ncurses UI. Live Linux capture (AF_PACKET), pcap/pcapng files, kernel BPF filters, flows, TCP stream follow, and cleartext-credential spotting. C++17."
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(APERTURE_SANITIZE "Build with AddressSanitizer + UBSan" OFF)
option(APERTURE_FUZZ "Also build the libFuzzer harness (needs clang)" OFF)

if(APERTURE_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)
if(WIN32)
  # PDCurses, normally from vcpkg (build.bat sets this up).
  find_package(unofficial-pdcurses CONFIG QUIET)
  if(TARGET unofficial::pdcurses::pdcurses)
    set(APERTURE_CURSES_INCLUDE "")
    set(APERTURE_CURSES_LIBS unofficial::pdcurses::pdcurses)
  else()
    find_package(Curses REQUIRED)
    set(APERTURE_CURSES_INCLUDE ${CURSES_INCLUDE_DIRS})
    set(APERTURE_CURSES_LIBS ${CURSES_LIBRARIES})
  endif()
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)
  if(MSVC)
    add_compile_options(/utf-8)
  endif()
else()
  set(CURSES_NEED_NCURSES TRUE)
  find_package(Curses REQUIRED)
  set(APERTURE_CURSES_INCLUDE ${CURSES_INCLUDE_DIRS})
  set(APERTURE_CURSES_LIBS ${CURSES_LIBRARIES})
endif()

# ---- platform-independent core: decoding, filters, BPF, pcap files, packet store ----
file(GLOB DISSECT_SRC CONFIGURE_DEPENDS src/dissect/*.cpp)
add_library(aperture_core
  src/parse/decode.cpp src/parse/defrag.cpp src/parse/analyze.cpp src/parse/hexdump.cpp
  ${DISSECT_SRC}
  src/filter/filter.cpp src/bpf/bpf.cpp
  src/io/pcap_io.cpp src/io/recorder.cpp
  src/core/store.cpp src/core/stream.cpp src/core/tls_decrypt.cpp src/core/findings.cpp src/core/export.cpp src/core/extract.cpp src/core/triage.cpp src/core/flow_analysis.cpp src/core/intel.cpp src/core/intel_setup.cpp
  src/net/resolver.cpp
  src/crypto/crypto.cpp
  src/app/inflate.cpp src/app/hpack.cpp src/app/appdecode.cpp src/app/quic_initial.cpp)
target_include_directories(aperture_core PUBLIC src)
target_link_libraries(aperture_core PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(aperture_core PUBLIC ws2_32)  # reverse DNS
endif()

# ---- live capture backends, one per platform ----
set(CAPTURE_SRC src/capture/capture_factory.cpp src/capture/privileges.cpp)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND CAPTURE_SRC src/capture/af_packet_source.cpp src/capture/interfaces_linux.cpp)
elseif(WIN32)
  list(APPEND CAPTURE_SRC src/capture/npcap_source.cpp)  # Npcap, loaded at runtime.
elseif(APPLE)
  list(APPEND CAPTURE_SRC src/capture/bpf_source.cpp)
endif()
add_library(aperture_capture ${CAPTURE_SRC} src/session/session.cpp src/capture/pcap_filter.cpp src/capture/remote_source.cpp src/dump/dump.cpp src/dump/headers.cpp)
target_link_libraries(aperture_capture PUBLIC aperture_core)

# libpcap is used only to compile tcpdump filter syntax. Windows loads it from Npcap at run time.
if(NOT WIN32)
  find_library(APERTURE_PCAP_LIBRARY pcap)
  find_path(APERTURE_PCAP_INCLUDE pcap/pcap.h)
  if(APERTURE_PCAP_LIBRARY AND APERTURE_PCAP_INCLUDE)
    target_compile_definitions(aperture_capture PRIVATE APERTURE_HAVE_LIBPCAP)
    target_include_directories(aperture_capture PRIVATE ${APERTURE_PCAP_INCLUDE})
    target_link_libraries(aperture_capture PRIVATE ${APERTURE_PCAP_LIBRARY})
  else()
    message(WARNING "libpcap not found: 'aperture dump' will not accept filter expressions (install libpcap-dev)")
  endif()
endif()

# ---- terminal UI ----
add_library(aperture_ui src/ui/app.cpp src/ui/theme.cpp src/ui/widgets.cpp)
target_include_directories(aperture_ui PUBLIC ${APERTURE_CURSES_INCLUDE})
target_link_libraries(aperture_ui PUBLIC aperture_core aperture_capture ${APERTURE_CURSES_LIBS})

add_executable(aperture src/main.cpp)
target_link_libraries(aperture PRIVATE aperture_ui aperture_capture)

if(MSVC)
  set(APERTURE_WARN /W4)
else()
  set(APERTURE_WARN -Wall -Wextra -Wpedantic)
endif()
foreach(t aperture aperture_core aperture_capture aperture_ui)
  target_compile_options(${t} PRIVATE ${APERTURE_WARN})
endforeach()

# ---- install, and an optional way to avoid running as root ----
install(TARGETS aperture RUNTIME DESTINATION bin)
install(DIRECTORY examples/ DESTINATION share/aperture/examples)
install(FILES LICENSE THIRD_PARTY_LICENSES DESTINATION share/aperture)
if(UNIX)
  # `cmake --build build --target setcap` lets aperture capture without sudo (Linux file capabilities).
  add_custom_target(setcap
    COMMAND sudo setcap cap_net_raw+eip $<TARGET_FILE:aperture>
    COMMENT "Granting CAP_NET_RAW to aperture (asks for sudo)"
    VERBATIM)
endif()

# ---- packages: `cpack --config build/CPackConfig.cmake` ----
set(CPACK_PACKAGE_NAME aperture)
set(CPACK_PACKAGE_VENDOR "Float64")
set(CPACK_PACKAGE_CONTACT "Float64")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Terminal packet sniffer")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
set(CPACK_STRIP_FILES TRUE)
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
if(WIN32)
  set(CPACK_GENERATOR ZIP)
elseif(APPLE)
  set(CPACK_GENERATOR TGZ)
else()
  set(CPACK_GENERATOR "TGZ;DEB")
endif()
include(CPack)

# ---- tools and tests ----
add_executable(bench tools/bench.cpp)
target_include_directories(bench PRIVATE tests)
target_link_libraries(bench PRIVATE aperture_core)

add_executable(mksample tools/mksample.cpp)
target_include_directories(mksample PRIVATE tests)
target_link_libraries(mksample PRIVATE aperture_core)

enable_testing()
function(aperture_test name)
  add_executable(${name} tests/${name}.cpp)
  target_include_directories(${name} PRIVATE tests)
  target_compile_definitions(${name} PRIVATE
    APERTURE_EXAMPLES_DIR="${CMAKE_SOURCE_DIR}/examples" APERTURE_TMP_DIR="${CMAKE_BINARY_DIR}"
    APERTURE_FIXTURES_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures")
  target_link_libraries(${name} PRIVATE aperture_core ${ARGN})
  # The tests use assert(); never let a Release/RelWithDebInfo build silently turn them into no-ops.
  if(MSVC)
    target_compile_options(${name} PRIVATE /UNDEBUG)
  else()
    target_compile_options(${name} PRIVATE -UNDEBUG)
  endif()
  add_test(NAME ${name} COMMAND ${name})
endfunction()
aperture_test(crypto_test)
aperture_test(inflate_test)
aperture_test(parse_test)
aperture_test(filter_test)
aperture_test(bpf_test)
aperture_test(store_test)
aperture_test(tls_test)
aperture_test(quic_test)
aperture_test(findings_test)
aperture_test(export_test)
aperture_test(fuzz_smoke_test)
aperture_test(decode_gaps_test)
aperture_test(pcap_parity_test aperture_capture)
aperture_test(headers_test aperture_capture)
aperture_test(dissect_test)
aperture_test(triage_test aperture_capture)

if(APERTURE_FUZZ)
  add_executable(fuzz_decode fuzz/fuzz_decode.cpp)
  target_compile_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_libraries(fuzz_decode PRIVATE aperture_core)
  add_executable(fuzz_capture fuzz/fuzz_capture.cpp)
  target_compile_options(fuzz_capture PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(fuzz_capture PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_libraries(fuzz_capture PRIVATE aperture_core)
endif()
