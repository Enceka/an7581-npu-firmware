TOOLCHAIN ?= $(CURDIR)/.toolchain/root/usr
CROSS ?= $(TOOLCHAIN)/bin/riscv64-unknown-elf-
CC := $(CROSS)gcc
AR := $(CROSS)ar
OBJDUMP := $(CROSS)objdump
OBJCOPY := $(CROSS)objcopy
READELF := $(CROSS)readelf
ARCH := rv32imc_zicsr_zifencei
FLAGS := -march=$(ARCH) -mabi=ilp32 -mcmodel=medany -mno-relax -msmall-data-limit=0 -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -Os -g -Wall -Wextra -Werror
FLAGS += -B$(TOOLCHAIN)/bin/
FW ?= npu_rv32.bin
DATA ?= npu_data.bin
OBJECTS := build/payload.o build/instructions.o

.PHONY: all bootstrap inspect check evidence encoding-experiment clean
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

check: all evidence encoding-experiment
	python3 tools/check.py --prefix $(CROSS)

clean:
	rm -rf build

-include build/payload.d
