# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
project(crystal_node C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(crystal_node STATIC
    src/crystal_node.c
    src/crystal_crc32c.c
    src/crystal_sha256.c
    src/crystal_flash_writer.c
    src/crystal_binary_encoder.c
    src/crystal_port.c
)

target_include_directories(crystal_node PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(crystal_node PRIVATE -Wall -Wextra -Werror)
endif()

enable_testing()

add_executable(crystal_test
    test/main_test.c
    test/crystal_test_vectors.c
)
target_link_libraries(crystal_test PRIVATE crystal_node)
add_test(NAME crystal_unit_tests COMMAND crystal_test)

add_executable(turbine_valve_example
    examples/turbine_valve/main.c
)
target_link_libraries(turbine_valve_example PRIVATE crystal_node)
