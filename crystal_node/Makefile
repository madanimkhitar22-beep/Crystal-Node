# SPDX-License-Identifier: Apache-2.0
CC      ?= gcc
CFLAGS  := -std=c99 -Wall -Wextra -Werror -O2 -Iinclude

CORE_SRCS := \
	src/crystal_node.c \
	src/crystal_crc32c.c \
	src/crystal_sha256.c \
	src/crystal_flash_writer.c \
	src/crystal_binary_encoder.c \
	src/crystal_port.c

TEST_SRCS := test/main_test.c test/crystal_test_vectors.c
EX_SRCS   := examples/turbine_valve/main.c

.PHONY: all test example clean

all: build/crystal_test build/turbine_valve

build:
	mkdir -p build

build/crystal_test: $(CORE_SRCS) $(TEST_SRCS) | build
	$(CC) $(CFLAGS) $(CORE_SRCS) $(TEST_SRCS) -o $@

build/turbine_valve: $(CORE_SRCS) $(EX_SRCS) | build
	$(CC) $(CFLAGS) $(CORE_SRCS) $(EX_SRCS) -o $@

test: build/crystal_test
	./build/crystal_test

example: build/turbine_valve
	./build/turbine_valve examples/turbine_valve/turbine_valve_capture.crystal

clean:
	rm -rf build examples/turbine_valve/turbine_valve_capture.crystal
