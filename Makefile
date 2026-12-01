.DEFAULT_GOAL := all
.DELETE_ON_ERROR:

TOOLCHAIN ?= $(CURDIR)/.toolchain/root/usr
CROSS ?= $(TOOLCHAIN)/bin/riscv64-unknown-elf-
CC := $(CROSS)gcc
AR := $(CROSS)ar
OBJDUMP := $(CROSS)objdump
OBJCOPY := $(CROSS)objcopy
READELF := $(CROSS)readelf

ISA_BUILD ?= build/isa
ISA_FLAGS := -B$(TOOLCHAIN)/bin/ -march=rv32imc_zicsr_zifencei -mabi=ilp32 -mno-relax
ISA_SAMPLES := $(addprefix $(ISA_BUILD)/,standard_encoding custom_encoding)
ISA_GOALS := all check inspect encoding-experiment aes128-rv32i aes-cbc-rv32i aes-mc-rv32i aes-mc-host check-aes-mc npu-perf-rv32i qdma-shaper-rv32i

.PHONY: $(ISA_GOALS) bootstrap clean
all: encoding-experiment

aes128-rv32i: $(ISA_BUILD)/npu_aes128.o $(ISA_BUILD)/npu_aes_request.o

include experiments/aes-cbc/build.mk
include experiments/aes-mc/build.mk

QDMA_SHAPER_FLAGS := -B$(TOOLCHAIN)/bin/ -march=rv32i_zicsr_zifencei -mabi=ilp32 -mno-relax

qdma-shaper-rv32i: $(ISA_BUILD)/qdma-shaper.bin

$(ISA_BUILD)/npu_qdma_shaper.o: src/npu_qdma_shaper.c include/npu_qdma_shaper.h include/npu_platform.h Makefile | $(ISA_BUILD)
	$(CC) $(QDMA_SHAPER_FLAGS) -O2 -ffreestanding -fno-builtin -mcmodel=medany -msmall-data-limit=0 -Wall -Wextra -Werror -Iinclude -c $< -o $@

$(ISA_BUILD)/qdma-shaper-start.o: experiments/aes-cbc/start.S Makefile | $(ISA_BUILD)
	$(CC) $(QDMA_SHAPER_FLAGS) -DNPU_STANDALONE_ENTRY=npu_qdma_serve -c $< -o $@

$(ISA_BUILD)/qdma-shaper.elf: $(ISA_BUILD)/qdma-shaper-start.o $(ISA_BUILD)/npu_qdma_shaper.o experiments/aes-cbc/firmware.ld
	$(CC) $(QDMA_SHAPER_FLAGS) -nostdlib -Wl,--gc-sections,--build-id=none,-T,$(lastword $^) $(filter %.o,$^) -lgcc -o $@

$(ISA_BUILD)/qdma-shaper.bin: $(ISA_BUILD)/qdma-shaper.elf
	$(OBJCOPY) -O binary $< $@

$(ISA_BUILD)/npu_aes_request.o: include/npu_aes_request.h
$(ISA_BUILD)/npu_aes128.o $(ISA_BUILD)/npu_aes_request.o: $(ISA_BUILD)/%.o: src/%.c include/npu_aes128.h Makefile | $(ISA_BUILD)
	$(CC) -B$(TOOLCHAIN)/bin/ -march=rv32i -mabi=ilp32 -O2 -ffreestanding -fno-builtin -mno-relax -msmall-data-limit=0 -Wall -Wextra -Werror -Iinclude -c $< -o $@

encoding-experiment: $(addsuffix .o,$(ISA_SAMPLES)) $(addsuffix .dis,$(ISA_SAMPLES)) $(addsuffix .attributes,$(ISA_SAMPLES))

check: encoding-experiment
	python3 tests/check_isa.py --prefix "$(CROSS)" "$(ISA_BUILD)"

inspect: encoding-experiment
	cat $(addsuffix .attributes,$(ISA_SAMPLES))

$(ISA_BUILD):
	mkdir -p $@

$(addsuffix .o,$(ISA_SAMPLES)): $(ISA_BUILD)/%.o: experiments/%.S $(lastword $(MAKEFILE_LIST)) | $(ISA_BUILD)
	$(CC) $(ISA_FLAGS) -c $< -o $@

$(addsuffix .dis,$(ISA_SAMPLES)): $(ISA_BUILD)/%.dis: $(ISA_BUILD)/%.o
	$(OBJDUMP) -d -M no-aliases $< > $@

$(addsuffix .attributes,$(ISA_SAMPLES)): $(ISA_BUILD)/%.attributes: $(ISA_BUILD)/%.o
	LC_ALL=C $(READELF) -h -A $< > $@

bootstrap:
	sh tools/bootstrap.sh

clean:
	rm -rf build

ifneq ($(filter-out $(ISA_GOALS) bootstrap clean $(ISA_BUILD) $(ISA_BUILD)/%,$(MAKECMDGOALS)),)
HOST_CC ?= cc
CT_BRIDGE_GUARD ?= 0
CT_SHORT_PAD ?= 0
CT_TDMA_BANK ?= 0
CT_NATIVE_PAIRS ?= 0
CT_FE_GENERIC ?= 0
CT_FE_NATIVE ?= 0
CT_FE_PON_GENERIC ?= 0
CT_FE_PON_AUTH ?= 0
CT_FE_PIPELINE ?= 0
CT_FE_TUNNEL_FLUSH ?= 0
ifneq ($(filter $(CT_FE_TUNNEL_FLUSH),0 1),$(CT_FE_TUNNEL_FLUSH))
$(error CT_FE_TUNNEL_FLUSH must be 0 or 1)
endif
ifeq ($(CT_FE_TUNNEL_FLUSH),1)
ifneq ($(CT_FE_GENERIC):$(CT_FE_PIPELINE),1:1)
$(error CT_FE_TUNNEL_FLUSH requires CT_FE_GENERIC=1 and CT_FE_PIPELINE=1)
endif
endif
CT_FE_AUTH ?= 0
CT_FE_TUNNEL_RX ?= 0
ifneq ($(filter $(CT_FE_TUNNEL_RX),0 1),$(CT_FE_TUNNEL_RX))
$(error CT_FE_TUNNEL_RX must be 0 or 1)
endif
ifeq ($(CT_FE_TUNNEL_RX),1)
ifneq ($(CT_FE_TUNNEL_FLUSH):$(CT_FE_AUTH):$(CT_FE_PON_GENERIC):$(CT_FE_PON_AUTH),1:0:0:0)
$(error CT_FE_TUNNEL_RX requires CT_FE_TUNNEL_FLUSH=1 and the LAN-only, non-auth profile)
endif
endif
CT_FE_AUTH_MAILBOX ?= 0
CT_BANK1_GATE ?= 0
CT_ETH_RETURN ?= 0
CT_ETH_RETURN_DMA ?= 0
CT_FE_SOURCE_PORT ?= 24
CT_FE_MAX_FRAME ?= 1518
ifneq ($(filter $(CT_FE_NATIVE),0 1),$(CT_FE_NATIVE))
$(error CT_FE_NATIVE must be 0 or 1)
endif
ifeq ($(CT_FE_NATIVE),1)
ifneq ($(CT_NATIVE_PAIRS):$(CT_FE_GENERIC),1:1)
$(error CT_FE_NATIVE=1 requires CT_NATIVE_PAIRS=1 CT_FE_GENERIC=1)
endif
endif
ifneq ($(filter $(CT_FE_GENERIC),0 1),$(CT_FE_GENERIC))
$(error CT_FE_GENERIC must be 0 or 1)
endif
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
FLAGS += -DNPU_CT_FE_AUTH=$(CT_FE_AUTH) -DNPU_CT_FE_AUTH_MAILBOX=$(CT_FE_AUTH_MAILBOX) -DNPU_CT_BANK1_GATE=$(CT_BANK1_GATE) -DNPU_CT_ETH_RETURN=$(CT_ETH_RETURN) -DNPU_CT_ETH_RETURN_DMA=$(CT_ETH_RETURN_DMA)
FLAGS += -DNPU_CT_FE_NATIVE=$(CT_FE_NATIVE) -DNPU_CT_FE_PON_GENERIC=$(CT_FE_PON_GENERIC) -DNPU_CT_FE_PON_AUTH=$(CT_FE_PON_AUTH) -DNPU_CT_FE_PIPELINE=$(CT_FE_PIPELINE)
FLAGS += -DNPU_CT_FE_GENERIC=$(CT_FE_GENERIC) -DNPU_CT_FE_SOURCE_PORT=$(CT_FE_SOURCE_PORT) -DNPU_CT_FE_MAX_FRAME=$(CT_FE_MAX_FRAME)
FLAGS += -DNPU_CT_FE_TUNNEL_FLUSH=$(CT_FE_TUNNEL_FLUSH) -DNPU_CT_FE_TUNNEL_RX=$(CT_FE_TUNNEL_RX)
FW ?= npu_rv32.bin
DATA ?= npu_data.bin
OBJECTS := build/payload.o build/instructions.o build/platform.o build/uart.o build/mailbox.o build/wifi_host_rx.o build/tunnel.o build/fe_bridge.o build/ingress_auth.o build/eth_return.o

.PHONY: legacy legacy-inspect legacy-check evidence host-test ct-guard-test ct-short-pad-test stock-diff boot-smoke ram-payload fe-fault-latch-test hart7-boot-test
legacy: build/libnpu-payload.a build/lab.elf build/lab.dis build/lab.attributes

build:
	mkdir -p $@

build/payload.o: src/payload.c | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/instructions.o: src/instructions.S | build
	$(CC) $(FLAGS) -c $< -o $@

build/start.o: src/start.S | build
	$(CC) $(FLAGS) -c $< -o $@

build/platform.o: src/platform.c include/npu_platform.h include/npu_mailbox.h build/.ct-fe-generic-$(CT_FE_GENERIC)-$(CT_FE_SOURCE_PORT)-$(CT_FE_MAX_FRAME) | build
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

build/.ct-fe-native-$(CT_FE_NATIVE)-$(CT_FE_PON_GENERIC)-$(CT_FE_PON_AUTH)-$(CT_FE_PIPELINE)-$(CT_FE_AUTH)-$(CT_FE_AUTH_MAILBOX)-$(CT_BANK1_GATE)-$(CT_ETH_RETURN)-$(CT_ETH_RETURN_DMA): | build
	rm -f build/.ct-fe-native-*
	touch $@

build/mailbox.o build/fe_bridge.o build/wifi_host_rx.o build/eth_return.o build/ingress_auth.o: build/.ct-fe-native-$(CT_FE_NATIVE)-$(CT_FE_PON_GENERIC)-$(CT_FE_PON_AUTH)-$(CT_FE_PIPELINE)-$(CT_FE_AUTH)-$(CT_FE_AUTH_MAILBOX)-$(CT_BANK1_GATE)-$(CT_ETH_RETURN)-$(CT_ETH_RETURN_DMA)

build/.ct-fe-generic-$(CT_FE_GENERIC)-$(CT_FE_SOURCE_PORT)-$(CT_FE_MAX_FRAME): | build
	rm -f build/.ct-fe-generic-*
	touch $@

build/eth_return.o: src/eth_return.c include/npu_eth_return.h include/npu_eth_return_abi.h | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/ingress_auth.o: src/ingress_auth.c include/npu_ingress_auth.h | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/fe_bridge.o: src/fe_bridge.c build/.ct-fe-generic-$(CT_FE_GENERIC)-$(CT_FE_SOURCE_PORT)-$(CT_FE_MAX_FRAME) | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/mailbox.o: src/mailbox.c include/npu_mailbox.h include/npu_platform.h include/npu_ct_guard.h include/npu_native_pairs.h build/.ct-bridge-guard-$(CT_BRIDGE_GUARD) build/.ct-short-pad-$(CT_SHORT_PAD) build/.ct-tdma-bank-$(CT_TDMA_BANK) build/.ct-native-pairs-$(CT_NATIVE_PAIRS) build/.ct-fe-generic-$(CT_FE_GENERIC)-$(CT_FE_SOURCE_PORT)-$(CT_FE_MAX_FRAME) | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/wifi_host_rx.o: src/wifi_host_rx.c build/.ct-native-pairs-$(CT_NATIVE_PAIRS) | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/tunnel.o: src/tunnel.c | build
	$(CC) $(FLAGS) -MMD -MP -c $< -o $@

build/.ct-fe-tunnel-flush-$(CT_FE_TUNNEL_FLUSH)-$(CT_FE_TUNNEL_RX): | build
	rm -f build/.ct-fe-tunnel-flush-*
	touch $@
build/tunnel.o build/fe_bridge.o: build/.ct-fe-tunnel-flush-$(CT_FE_TUNNEL_FLUSH)-$(CT_FE_TUNNEL_RX)

build/libnpu-payload.a: $(OBJECTS)
	$(AR) rcsD $@ $^

build/lab.elf: build/start.o $(OBJECTS) link/lab.ld
	$(CC) $(FLAGS) -nostdlib -nostartfiles -Wl,--no-relax,--build-id=none,-T,link/lab.ld,-Map,build/lab.map -o $@ build/start.o $(OBJECTS)

build/lab.dis: build/lab.elf
	$(OBJDUMP) -d -M no-aliases $< > $@

build/lab.attributes: build/lab.elf
	$(READELF) -h -A -l $< > $@

legacy-inspect: legacy
	cat build/lab.attributes

evidence: | build
	python3 tools/evidence.py --firmware $(FW) --data $(DATA) --output build/firmware-evidence.json

legacy-check: legacy evidence host-test
	python3 tools/check.py --prefix $(CROSS)

stock-diff: legacy
	python3 tools/stock_mailbox_diff.py --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/stock-mailbox-diff.json

boot-smoke: legacy
	python3 tools/stock_mailbox_diff.py --boot-only --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/boot-smoke.json

hart7-boot-test: legacy
	python3 tools/fe_hart7_boot.py --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/hart7-boot.json

build/ram-npu_rv32.bin: build/lab.elf
	$(OBJCOPY) -O binary --only-section=.text $< $@

ram-payload: build/ram-npu_rv32.bin
	python3 tools/ram_payload.py --build build

fe-fault-latch-test: legacy
	@test "$(CT_FE_NATIVE)" = 1 || { echo 'fe-fault-latch-test requires the ABI3 FE native build profile' >&2; exit 1; }
	python3 tools/fe_fault_latch_diff.py --firmware $(FW) --data $(DATA) --elf build/lab.elf --output build/fe-fault-latch-diff.json
	python3 tests/fault_latch_decode_test.py

host-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -Iinclude -std=c11 -O2 -Wall -Wextra -Werror tests/stock_protocol_test.c src/mailbox.c src/wifi_host_rx.c src/tunnel.c src/uart.c -o build/stock_protocol_test
	build/stock_protocol_test
	$(HOST_CC) -Iinclude -std=c11 -O2 -Wall -Wextra -Werror tests/eth_return_service_test.c -o build/eth_return_service_test
	build/eth_return_service_test

ct-guard-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -DNPU_CT_BRIDGE_GUARD=$(CT_BRIDGE_GUARD) -Iinclude -std=c11 -O2 -Wall -Wextra -Werror tests/ct_guard_test.c -o build/ct_guard_test
	build/ct_guard_test

ct-short-pad-test: | build
	$(HOST_CC) -DNPU_HOST_TEST -DNPU_CT_BRIDGE_GUARD=2 -DNPU_CT_SHORT_PAD=1 -Iinclude -std=c11 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror tests/short_pad_test.c -o build/short_pad_test
	build/short_pad_test

-include build/payload.d build/platform.d build/uart.d build/mailbox.d build/wifi_host_rx.d build/tunnel.d build/fe_bridge.d build/eth_return.d
endif
