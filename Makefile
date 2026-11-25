TOOLCHAIN ?= $(CURDIR)/.toolchain/root/usr
CROSS ?= $(TOOLCHAIN)/bin/riscv64-unknown-elf-
CC := $(CROSS)gcc
AR := $(CROSS)ar
OBJDUMP := $(CROSS)objdump
OBJCOPY := $(CROSS)objcopy
READELF := $(CROSS)readelf
HOST_CC ?= cc
ARCH := rv32imc_zicsr_zifencei
FLAGS := -march=$(ARCH) -mabi=ilp32 -mcmodel=medany -mno-relax -msmall-data-limit=0 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -Os -g -Wall -Wextra -Werror -Iinclude
FLAGS += -B$(TOOLCHAIN)/bin/
FW ?= npu_rv32.bin
DATA ?= npu_data.bin
OBJECTS := build/payload.o build/instructions.o build/platform.o build/uart.o build/mailbox.o build/wifi_host_rx.o build/tunnel.o

.PHONY: all bootstrap inspect check evidence encoding-experiment host-test stock-diff boot-smoke ram-payload clean
all: build/libnpu-payload.a build/lab.elf build/lab.dis build/lab.attributes

bootstrap:
	sh tools/bootstrap.sh

build:
	mkdir -p $@

build/payload.o: src/payload.c | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/instructions.o: src/instructions.S | build
	$(CC) $(FLAGS) -c $< -o $@

build/start.o: src/start.S | build
	$(CC) $(FLAGS) -c $< -o $@

build/platform.o: src/platform.c include/npu_platform.h include/npu_mailbox.h | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/uart.o: src/uart.c include/npu_platform.h | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/mailbox.o: src/mailbox.c include/npu_mailbox.h include/npu_platform.h | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/wifi_host_rx.o: src/wifi_host_rx.c | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/tunnel.o: src/tunnel.c | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/libnpu-payload.a: $(OBJECTS)
	$(AR) rcsD $@ $^

build/lab.elf: build/start.o $(OBJECTS) link/lab.ld
	$(CC) $(FLAGS) -nostdlib -nostartfiles -Wl,--no-relax,--build-id=none,-T,link/lab.ld,-Map,build/lab.map -o $@ build/start.o $(OBJECTS)

build/lab.dis: build/lab.elf
	$(OBJDUMP) -d -M no-aliases $< > $@

build/lab.attributes: build/lab.elf
	$(READELF) -h -A -l $< > $@

inspect: all
	cat build/lab.attributes

encoding-experiment: | build
	$(CC) $(FLAGS) -c experiments/custom_encoding.S -o build/custom_encoding.o
	$(OBJDUMP) -d build/custom_encoding.o > build/custom_encoding.dis

evidence: | build
	python3 tools/evidence.py --firmware $(FW) --data $(DATA) --output build/firmware-evidence.json

check: all evidence host-test
	python3 tools/check.py --prefix $(CROSS)

stock-diff: all
	python3 tools/stock_mailbox_diff.py --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/stock-mailbox-diff.json

boot-smoke: all
	python3 tools/stock_mailbox_diff.py --boot-only --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/boot-smoke.json

build/ram-npu_rv32.bin: build/lab.elf
	$(OBJCOPY) -O binary --only-section=.text $< $@

ram-payload: build/ram-npu_rv32.bin
	python3 tools/ram_payload.py --build build

host-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -Iinclude -std=c11 -O2 -Wall -Wextra -Werror tests/stock_protocol_test.c src/mailbox.c src/wifi_host_rx.c src/tunnel.c src/uart.c -o build/stock_protocol_test
	build/stock_protocol_test

clean:
	rm -rf build

-include build/payload.d build/platform.d build/uart.d build/mailbox.d build/wifi_host_rx.d build/tunnel.d
