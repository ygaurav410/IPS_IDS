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
    src/detection/AnomalyDetectionEngine.cpp
    src/detection/CompositeDetectionEngine.cpp
    src/detection/RuleParser.cpp
    src/detection/SignatureDetectionEngine.cpp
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

add_executable(json_line_logger_smoke
    tests/json_line_logger_smoke.cpp
)

target_include_directories(json_line_logger_smoke
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(json_line_logger_smoke
    PRIVATE
        nids_core
)

if (MSVC)
    target_compile_options(json_line_logger_smoke PRIVATE /W4 /permissive-)
else ()
    target_compile_options(json_line_logger_smoke PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_test(NAME json_line_logger_smoke COMMAND json_line_logger_smoke)

add_executable(rule_parser_smoke
    tests/rule_parser_smoke.cpp
)

target_include_directories(rule_parser_smoke
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(rule_parser_smoke
    PRIVATE
        nids_core
)

if (MSVC)
    target_compile_options(rule_parser_smoke PRIVATE /W4 /permissive-)
else ()
    target_compile_options(rule_parser_smoke PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_test(NAME rule_parser_smoke COMMAND rule_parser_smoke)

add_executable(signature_detection_smoke
    tests/signature_detection_smoke.cpp
)

target_include_directories(signature_detection_smoke
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(signature_detection_smoke
    PRIVATE
        nids_core
)

if (MSVC)
    target_compile_options(signature_detection_smoke PRIVATE /W4 /permissive-)
else ()
    target_compile_options(signature_detection_smoke PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_test(NAME signature_detection_smoke COMMAND signature_detection_smoke)

add_executable(anomaly_detection_smoke
    tests/anomaly_detection_smoke.cpp
)

target_include_directories(anomaly_detection_smoke
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(anomaly_detection_smoke
    PRIVATE
        nids_core
)

if (MSVC)
    target_compile_options(anomaly_detection_smoke PRIVATE /W4 /permissive-)
else ()
    target_compile_options(anomaly_detection_smoke PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif ()

add_test(NAME anomaly_detection_smoke COMMAND anomaly_detection_smoke)
