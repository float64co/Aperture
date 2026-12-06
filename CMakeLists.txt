cmake_minimum_required(VERSION 3.16)
project(photon VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(PHOTON_SANITIZE "Build with AddressSanitizer + UBSan" OFF)
option(PHOTON_FUZZ "Also build the libFuzzer harness (needs clang)" OFF)

if(PHOTON_SANITIZE AND NOT MSVC)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)
if(WIN32)
  # PDCurses, normally from vcpkg (build.bat sets this up).
  find_package(unofficial-pdcurses CONFIG QUIET)
  if(TARGET unofficial::pdcurses::pdcurses)
    set(PHOTON_CURSES_INCLUDE "")
    set(PHOTON_CURSES_LIBS unofficial::pdcurses::pdcurses)
  else()
    find_package(Curses REQUIRED)
    set(PHOTON_CURSES_INCLUDE ${CURSES_INCLUDE_DIRS})
    set(PHOTON_CURSES_LIBS ${CURSES_LIBRARIES})
  endif()
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX)
  if(MSVC)
    add_compile_options(/utf-8)
  endif()
else()
  set(CURSES_NEED_NCURSES TRUE)
  find_package(Curses REQUIRED)
  set(PHOTON_CURSES_INCLUDE ${CURSES_INCLUDE_DIRS})
  set(PHOTON_CURSES_LIBS ${CURSES_LIBRARIES})
endif()

# ---- platform-independent core: decoding, filters, BPF, pcap files, packet store ----
add_library(photon_core
  src/parse/decode.cpp src/parse/analyze.cpp src/parse/detectors.cpp src/parse/hexdump.cpp
  src/filter/filter.cpp src/bpf/bpf.cpp
  src/io/pcap_io.cpp
  src/core/store.cpp src/core/stream.cpp
  src/net/resolver.cpp)
target_include_directories(photon_core PUBLIC src)
target_link_libraries(photon_core PUBLIC Threads::Threads)

# ---- live capture backends, one per platform ----
set(CAPTURE_SRC src/capture/capture_factory.cpp)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  list(APPEND CAPTURE_SRC src/capture/af_packet_source.cpp src/capture/interfaces_linux.cpp)
elseif(WIN32)
  list(APPEND CAPTURE_SRC src/capture/npcap_source.cpp)  # Npcap, loaded at runtime. Not yet built on Windows.
endif()
add_library(photon_capture ${CAPTURE_SRC} src/session/session.cpp)
target_link_libraries(photon_capture PUBLIC photon_core)

# ---- terminal UI ----
add_library(photon_ui src/ui/app.cpp src/ui/theme.cpp src/ui/widgets.cpp)
target_include_directories(photon_ui PUBLIC ${PHOTON_CURSES_INCLUDE})
target_link_libraries(photon_ui PUBLIC photon_core photon_capture ${PHOTON_CURSES_LIBS})

add_executable(photon src/main.cpp)
target_link_libraries(photon PRIVATE photon_ui)

if(MSVC)
  set(PHOTON_WARN /W4)
else()
  set(PHOTON_WARN -Wall -Wextra -Wpedantic)
endif()
foreach(t photon photon_core photon_capture photon_ui)
  target_compile_options(${t} PRIVATE ${PHOTON_WARN})
endforeach()

# ---- install, and an optional way to avoid running as root ----
install(TARGETS photon RUNTIME DESTINATION bin)
install(DIRECTORY examples/ DESTINATION share/photon/examples)
if(UNIX)
  # `cmake --build build --target setcap` lets photon capture without sudo (Linux file capabilities).
  add_custom_target(setcap
    COMMAND sudo setcap cap_net_raw+eip $<TARGET_FILE:photon>
    COMMENT "Granting CAP_NET_RAW to photon (asks for sudo)"
    VERBATIM)
endif()

# ---- tools and tests ----
add_executable(bench tools/bench.cpp)
target_include_directories(bench PRIVATE tests)
target_link_libraries(bench PRIVATE photon_core)

add_executable(mksample tools/mksample.cpp)
target_include_directories(mksample PRIVATE tests)
target_link_libraries(mksample PRIVATE photon_core)

enable_testing()
function(photon_test name)
  add_executable(${name} tests/${name}.cpp)
  target_include_directories(${name} PRIVATE tests)
  target_compile_definitions(${name} PRIVATE
    PHOTON_EXAMPLES_DIR="${CMAKE_SOURCE_DIR}/examples" PHOTON_TMP_DIR="${CMAKE_BINARY_DIR}")
  target_link_libraries(${name} PRIVATE photon_core ${ARGN})
  add_test(NAME ${name} COMMAND ${name})
endfunction()
photon_test(parse_test)
photon_test(filter_test)
photon_test(bpf_test)
photon_test(store_test)
photon_test(fuzz_smoke_test)

if(PHOTON_FUZZ)
  add_executable(fuzz_decode fuzz/fuzz_decode.cpp)
  target_compile_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_libraries(fuzz_decode PRIVATE photon_core)
endif()
