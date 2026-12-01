AES_MC_BUILD = $(ISA_BUILD)/aes-mc
AES_MC_PORT = experiments/aes-mc
AES_MC_OBJECTS = $(addprefix $(AES_MC_BUILD)/,start.o aes.o runtime.o service.o aes_tt.o tables.o)

aes-mc-rv32i: $(AES_MC_BUILD)/firmware.bin

$(AES_MC_BUILD):
	mkdir -p $@

$(AES_MC_BUILD)/aes.o: $(AES_CBC_BUILD)/aes.o | $(AES_MC_BUILD)
	cp $< $@

$(AES_MC_BUILD)/runtime.o: $(AES_CBC_BUILD)/runtime.o | $(AES_MC_BUILD)
	cp $< $@

$(AES_MC_BUILD)/service.o: src/npu_aes_mc.c include/npu_aes_mc.h $(AES_CBC_VENDOR)/.verified $(AES_CBC_PORT)/npu_mbedtls_config.h $(AES_MC_PORT)/build.mk | $(AES_MC_BUILD)
	$(CC) $(AES_CBC_FLAGS) -march=rv32i_zicsr -c $< -o $@

$(AES_MC_BUILD)/aes_tt.o: $(AES_MC_PORT)/aes_tt.S $(AES_MC_PORT)/build.mk | $(AES_MC_BUILD)
	$(CC) $(AES_CBC_FLAGS) -c $< -o $@

$(AES_MC_BUILD)/tables.S: $(AES_MC_PORT)/gen_tables.py | $(AES_MC_BUILD)
	python3 $< $@

$(AES_MC_BUILD)/tables.o: $(AES_MC_BUILD)/tables.S
	$(CC) $(AES_CBC_FLAGS) -c $< -o $@

$(AES_MC_BUILD)/start.o: $(AES_MC_PORT)/start.S $(AES_MC_PORT)/build.mk | $(AES_MC_BUILD)
	$(CC) $(AES_CBC_FLAGS) -march=rv32i_zicsr_zifencei -c $< -o $@

$(AES_MC_BUILD)/firmware.elf: $(AES_MC_OBJECTS) $(AES_MC_PORT)/firmware.ld
	$(CC) $(AES_CBC_FLAGS) -march=rv32i_zicsr_zifencei -nostdlib -Wl,--gc-sections,--build-id=none,-T,$(AES_MC_PORT)/firmware.ld $(AES_MC_OBJECTS) -o $@

$(AES_MC_BUILD)/firmware.bin: $(AES_MC_BUILD)/firmware.elf
	$(OBJCOPY) -O binary $< $@


# AArch64 host benchmark for RAM sessions; needs an OpenWrt musl cross compiler.
AARCH64_CC ?= aarch64-openwrt-linux-musl-gcc

aes-mc-host: $(AES_MC_BUILD)/host

$(AES_MC_BUILD)/host: $(AES_MC_PORT)/host.c include/npu_aes_mc.h | $(AES_MC_BUILD)
	$(AARCH64_CC) -std=c11 -O2 -Wall -Wextra -Werror -Iinclude -static -s $< -o $@

check-aes-mc: $(AES_MC_BUILD)/firmware.bin
	python3 tests/check_aes_mc.py $<

# Per-instruction timing of ALU, SRAM and cached DRAM accesses on all harts.
npu-perf-rv32i: $(ISA_BUILD)/npu-perf/perf.bin

$(ISA_BUILD)/npu-perf/perf.elf: experiments/npu-perf/perf.S
	mkdir -p $(@D)
	$(CC) -B$(TOOLCHAIN)/bin/ -march=rv32i_zicsr -mabi=ilp32 -mno-relax -nostdlib -Wl,-Ttext=0x84000000,--build-id=none $< -o $@

$(ISA_BUILD)/npu-perf/perf.bin: $(ISA_BUILD)/npu-perf/perf.elf
	$(OBJCOPY) -O binary $< $@
