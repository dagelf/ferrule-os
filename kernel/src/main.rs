#![no_std]
#![no_main]

mod apic;
mod boot;
mod elf;
mod gdt;
mod idt;
mod iommu;
mod mm;
mod proc;
mod serial;
mod syscall;

use core::panic::PanicInfo;

static NIC_DRIVER_ELF: &[u8] = include_bytes!("../../target/user/nic_driver.elf");
static CONNTRACK_ELF: &[u8] = include_bytes!("../../target/user/conntrack.elf");
static POSIX_SANDBOX_ELF: &[u8] = include_bytes!("../../target/user/posix_sandbox.elf");
static FAULT_PROBE_ELF: &[u8] = include_bytes!("../../target/user/fault_probe.elf");

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    serial::init();
    kprintln!("================================================================");
    kprintln!("  Ferrule Microkernel v0.3 (x86-64, full Ring 0 security model)");
    kprintln!("  CNode | W^X | SMEP/SMAP | IOPL=0 IOPB | LAPIC Preempt | VT-d");
    kprintln!("================================================================");

    gdt::init();
    idt::init();
    syscall::init();
    apic::init();
    iommu::probe_virtio_net();
    iommu::init_vtd();
    mm::mark_kernel_baseline();

    proc::spawn("nic_driver", NIC_DRIVER_ELF, true);
    proc::spawn("conntrack", CONNTRACK_ELF, false);
    proc::spawn("posix_sandbox", POSIX_SANDBOX_ELF, false);
    proc::spawn("fault_probe", FAULT_PROBE_ELF, false);

    kprintln!("[RING0] dropping to Ring 3...");
    proc::start_first_process();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("[RING0 PANIC] {}", info);
    serial::qemu_exit(2);
}
