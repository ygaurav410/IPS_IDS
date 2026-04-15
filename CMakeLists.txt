cmake_minimum_required(VERSION 3.20)

project(ips_ids
    VERSION 0.1.0
    DESCRIPTION "Modular Network Intrusion Detection and Prevention System foundation"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
find_path(PCAP_INCLUDE_DIR NAMES pcap.h pcap/pcap.h)
find_library(PCAP_LIBRARY NAMES pcap)

if (NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
    message(FATAL_ERROR "libpcap was not found. Install libpcap-dev (or equivalent) before building.")
endif ()

add_library(nids_core STATIC
    src/config/RuntimeConfig.cpp
    src/logging/JsonLineLogger.cpp
    src/parsing/PacketParser.cpp
    src/pipeline/PacketPipeline.cpp
    src/decision/SimpleDecisionEngine.cpp
)

target_include_directories(nids_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if (MSVC)
    target_compile_options(nids_core PRIVATE /W4 /permissive-)
else ()
    target_compile_options(nids_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_library(nids_capture STATIC
    src/capture/LibpcapCaptureSource.cpp
)

target_include_directories(nids_capture
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${PCAP_INCLUDE_DIR}
)

target_link_libraries(nids_capture
    PUBLIC
        nids_core
        ${PCAP_LIBRARY}
        Threads::Threads
)

if (MSVC)
    target_compile_options(nids_capture PRIVATE /W4 /permissive-)
else ()
    target_compile_options(nids_capture PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_executable(nids_sensor
    src/app/Application.cpp
    src/main.cpp
)

target_include_directories(nids_sensor
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(nids_sensor
    PRIVATE
        nids_core
        nids_capture
)

if (MSVC)
    target_compile_options(nids_sensor PRIVATE /W4 /permissive-)
else ()
    target_compile_options(nids_sensor PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

enable_testing()

add_executable(packet_parser_smoke
    tests/packet_parser_smoke.cpp
    src/parsing/PacketParser.cpp
)

target_include_directories(packet_parser_smoke
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if (MSVC)
    target_compile_options(packet_parser_smoke PRIVATE /W4 /permissive-)
else ()
    target_compile_options(packet_parser_smoke PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_test(NAME packet_parser_smoke COMMAND packet_parser_smoke)

