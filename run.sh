#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

echo "==> Running host verification & invariant tests for kernel_model (zero unsafe)..."
cargo test -p kernel_model --target x86_64-unknown-linux-gnu

mkdir -p target/user

USER_RUSTFLAGS="-C relocation-model=static -C link-arg=-T$ROOT/user/linker.ld"
KERNEL_RUSTFLAGS="-C relocation-model=static -C link-arg=-T$ROOT/kernel/linker.ld"

echo "==> Building Ring 3 services (nic_driver, conntrack, posix_sandbox, fault_probe)..."
RUSTFLAGS="$USER_RUSTFLAGS" cargo build --release -p nic_driver -p conntrack -p posix_sandbox -p fault_probe

cp target/x86_64-unknown-none/release/nic_driver target/user/nic_driver.elf
cp target/x86_64-unknown-none/release/conntrack target/user/conntrack.elf
cp target/x86_64-unknown-none/release/posix_sandbox target/user/posix_sandbox.elf
cp target/x86_64-unknown-none/release/fault_probe target/user/fault_probe.elf

echo "==> Building hardened Ring 0 microkernel..."
RUSTFLAGS="$KERNEL_RUSTFLAGS" cargo build --release -p kernel

objcopy -O elf32-i386 target/x86_64-unknown-none/release/kernel target/ferrule-kernel.elf

echo "==> Booting Ferrule in QEMU (q35 + Intel VT-d IOMMU + NX/W^X/SMEP/SMAP + LAPIC + virtio-net)..."
set +e
qemu-system-x86_64 \
    -machine q35,kernel-irqchip=split \
    -cpu max \
    -device intel-iommu,aw-bits=39 \
    -kernel target/ferrule-kernel.elf \
    -m 128M \
    -nographic \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on
QEMU_STATUS=$?
set -e

if [ "$QEMU_STATUS" -eq 33 ]; then
    echo "==> QEMU exited cleanly (guest exit_code=0x10)."
    exit 0
else
    echo "==> QEMU exited with status $QEMU_STATUS"
    exit "$QEMU_STATUS"
fi
