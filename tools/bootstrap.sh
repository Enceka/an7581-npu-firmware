#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
package_dir="$project_dir/.toolchain/packages"
mkdir -p "$package_dir" "$project_dir/.toolchain/root"
cd "$package_dir"
apt-get download gcc-riscv64-unknown-elf=14.2.0+19 binutils-riscv64-unknown-elf=2.44-3+7+b1
printf '%s\n' \
  'c5637d336d9bb18dcba60c6cdee40a61a55eb45f7a5637bce00ecdc47b8295dc  gcc-riscv64-unknown-elf_14.2.0+19_amd64.deb' \
  '5e2d6b9fd803b475be267917ce543e79d3894026132aba91488736e6b17144a3  binutils-riscv64-unknown-elf_2.44-3+7+b1_amd64.deb' | sha256sum -c -
dpkg-deb -x gcc-riscv64-unknown-elf_14.2.0+19_amd64.deb "$project_dir/.toolchain/root"
dpkg-deb -x binutils-riscv64-unknown-elf_2.44-3+7+b1_amd64.deb "$project_dir/.toolchain/root"
"$project_dir/.toolchain/root/usr/bin/riscv64-unknown-elf-gcc" --version
