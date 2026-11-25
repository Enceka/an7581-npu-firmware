TOOLCHAIN ?= $(CURDIR)/.toolchain/root/usr
CROSS ?= $(TOOLCHAIN)/bin/riscv64-unknown-elf-
CC := $(CROSS)gcc
AR := $(CROSS)ar
OBJDUMP := $(CROSS)objdump
OBJCOPY := $(CROSS)objcopy
READELF := $(CROSS)readelf
HOST_CC ?= cc
CT_BRIDGE_GUARD ?= 0
CT_SHORT_PAD ?= 0
CT_TDMA_BANK ?= 0
CT_NATIVE_PAIRS ?= 0
ifneq ($(filter $(CT_NATIVE_PAIRS),0 1),$(CT_NATIVE_PAIRS))
$(error CT_NATIVE_PAIRS must be 0 or 1)
endif
ifeq ($(CT_NATIVE_PAIRS),1)
ifneq ($(CT_BRIDGE_GUARD):$(CT_SHORT_PAD):$(CT_TDMA_BANK),2:1:2)
$(error CT_NATIVE_PAIRS=1 requires CT_BRIDGE_GUARD=2 CT_SHORT_PAD=1 CT_TDMA_BANK=2)
endif
endif
ifneq ($(filter $(CT_TDMA_BANK),0 1 2),$(CT_TDMA_BANK))
$(error CT_TDMA_BANK must be 0, 1 or 2)
endif
ifeq ($(CT_TDMA_BANK),2)
ifneq ($(CT_BRIDGE_GUARD),2)
$(error CT_TDMA_BANK=2 requires CT_BRIDGE_GUARD=2)
endif
endif
ifneq ($(filter $(CT_SHORT_PAD),0 1),$(CT_SHORT_PAD))
$(error CT_SHORT_PAD must be 0 or 1)
endif
ifeq ($(CT_SHORT_PAD),1)
ifeq ($(CT_BRIDGE_GUARD),0)
$(error CT_SHORT_PAD requires CT_BRIDGE_GUARD=1 or 2)
endif
endif
ifneq ($(filter $(CT_BRIDGE_GUARD),0 1 2),$(CT_BRIDGE_GUARD))
$(error CT_BRIDGE_GUARD must be 0, 1 or 2)
endif
ARCH := rv32imc_zicsr_zifencei
FLAGS := -march=$(ARCH) -mabi=ilp32 -mcmodel=medany -mno-relax -msmall-data-limit=0 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -Os -g -Wall -Wextra -Werror -Iinclude
FLAGS += -B$(TOOLCHAIN)/bin/
FLAGS += -DNPU_CT_BRIDGE_GUARD=$(CT_BRIDGE_GUARD) -DNPU_CT_SHORT_PAD=$(CT_SHORT_PAD) -DNPU_CT_TDMA_BANK=$(CT_TDMA_BANK)
FLAGS += -DNPU_CT_NATIVE_PAIRS=$(CT_NATIVE_PAIRS)
FW ?= npu_rv32.bin
DATA ?= npu_data.bin
OBJECTS := build/payload.o build/instructions.o build/platform.o build/uart.o build/mailbox.o build/wifi_host_rx.o build/tunnel.o

.PHONY: all bootstrap inspect check evidence encoding-experiment host-test ct-guard-test ct-short-pad-test stock-diff boot-smoke ram-payload clean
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

build/.ct-short-pad-$(CT_SHORT_PAD): | build
	rm -f build/.ct-short-pad-0 build/.ct-short-pad-1
	touch $@

build/.ct-bridge-guard-$(CT_BRIDGE_GUARD): | build
	rm -f build/.ct-bridge-guard-0 build/.ct-bridge-guard-1 build/.ct-bridge-guard-2
	touch $@

build/.ct-tdma-bank-$(CT_TDMA_BANK): | build
	rm -f build/.ct-tdma-bank-0 build/.ct-tdma-bank-1 build/.ct-tdma-bank-2
	touch $@

build/.ct-native-pairs-$(CT_NATIVE_PAIRS): | build
	rm -f build/.ct-native-pairs-0 build/.ct-native-pairs-1
	touch $@

build/mailbox.o: src/mailbox.c include/npu_mailbox.h include/npu_platform.h include/npu_ct_guard.h include/npu_native_pairs.h build/.ct-bridge-guard-$(CT_BRIDGE_GUARD) build/.ct-short-pad-$(CT_SHORT_PAD) build/.ct-tdma-bank-$(CT_TDMA_BANK) build/.ct-native-pairs-$(CT_NATIVE_PAIRS) | build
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

ct-guard-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -DNPU_CT_BRIDGE_GUARD=$(CT_BRIDGE_GUARD) -Iinclude -std=c11 -O2 -Wall -Wextra -Werror tests/ct_guard_test.c -o build/ct_guard_test
	build/ct_guard_test

ct-short-pad-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -DNPU_CT_BRIDGE_GUARD=2 -DNPU_CT_SHORT_PAD=1 -Iinclude -std=c11 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror tests/short_pad_test.c -o build/short_pad_test
	build/short_pad_test

clean:
	rm -rf build

-include build/payload.d build/platform.d build/uart.d build/mailbox.d build/wifi_host_rx.d build/tunnel.d
