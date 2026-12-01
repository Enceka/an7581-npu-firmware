AES_CBC_BUILD = $(ISA_BUILD)/aes-cbc
AES_CBC_VENDOR = $(AES_CBC_BUILD)/mbedtls-3.6.6
AES_CBC_URL = https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.6
AES_CBC_SHA256 = 8fb65fae8dcae5840f793c0a334860a411f884cc537ea290ce1c52bb64ca007a
AES_CBC_PORT = experiments/aes-cbc
AES_CBC_FLAGS = -B$(TOOLCHAIN)/bin/ -march=rv32i -mabi=ilp32 -O2 -ffreestanding -fno-builtin -mcmodel=medany -mno-relax -msmall-data-limit=0 -ffunction-sections -fdata-sections -Wall -Wextra -Werror -Iinclude -I$(AES_CBC_PORT) -I$(AES_CBC_VENDOR)/include -DMBEDTLS_CONFIG_FILE='"npu_mbedtls_config.h"'
AES_CBC_OBJECTS = $(addprefix $(AES_CBC_BUILD)/,start.o aes.o runtime.o request.o)

aes-cbc-rv32i: $(AES_CBC_BUILD)/firmware.bin

$(AES_CBC_BUILD):
	mkdir -p $@

$(AES_CBC_VENDOR).tar.bz2: | $(AES_CBC_BUILD)
	curl --fail --location --retry 2 --output $@.tmp $(AES_CBC_URL)/$(@F)
	mv $@.tmp $@

$(AES_CBC_VENDOR)/.verified: $(AES_CBC_VENDOR).tar.bz2 $(AES_CBC_PORT)/build.mk
	printf '%s  %s\n' '$(AES_CBC_SHA256)' '$<' | shasum -a 256 -c -
	tar -xjf $< -C $(AES_CBC_BUILD)
	touch $@

$(AES_CBC_BUILD)/aes.o: $(AES_CBC_VENDOR)/.verified $(wildcard $(AES_CBC_PORT)/*.h) $(AES_CBC_PORT)/build.mk
	$(CC) $(AES_CBC_FLAGS) -c $(AES_CBC_VENDOR)/library/aes.c -o $@

$(AES_CBC_BUILD)/runtime.o: $(AES_CBC_PORT)/runtime.c $(AES_CBC_PORT)/string.h $(AES_CBC_PORT)/build.mk | $(AES_CBC_BUILD)
	$(CC) $(AES_CBC_FLAGS) -c $< -o $@

$(AES_CBC_BUILD)/request.o: src/npu_aes_cbc_request.c include/npu_aes_cbc_request.h $(AES_CBC_VENDOR)/.verified $(AES_CBC_PORT)/npu_mbedtls_config.h $(AES_CBC_PORT)/build.mk
	$(CC) $(AES_CBC_FLAGS) -c $< -o $@

$(AES_CBC_BUILD)/start.o: $(AES_CBC_PORT)/start.S $(AES_CBC_PORT)/build.mk | $(AES_CBC_BUILD)
	$(CC) $(AES_CBC_FLAGS) -march=rv32i_zicsr_zifencei -c $< -o $@

$(AES_CBC_BUILD)/firmware.elf: $(AES_CBC_OBJECTS) $(AES_CBC_PORT)/firmware.ld
	$(CC) $(AES_CBC_FLAGS) -march=rv32i_zicsr_zifencei -nostdlib -Wl,--gc-sections,--build-id=none,-T,$(AES_CBC_PORT)/firmware.ld $(AES_CBC_OBJECTS) -o $@

$(AES_CBC_BUILD)/firmware.bin: $(AES_CBC_BUILD)/firmware.elf
	$(OBJCOPY) -O binary $< $@
