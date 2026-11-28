#![no_std]

pub mod firewall;
pub mod packet;
pub mod spsc;
pub mod syscall;

pub const PAGE_SIZE: usize = 4096;

/// Distinct virtual addresses in each isolated Ring 3 CR3 address space,
/// all dual-mapped to the exact same physical frames via unforgeable capabilities.
pub const NIC_POOL_VADDR: u64 = 0x0000_0000_4000_0000;
pub const NIC_MMIO_VADDR: u64 = 0x0000_0000_4200_0000;
pub const CT_POOL_VADDR: u64 = 0x0000_0000_5000_0000;
pub const POSIX_POOL_VADDR: u64 = 0x0000_0000_6000_0000;

/// Modern VirtIO 1.0 MMIO BAR layout returned by Ring 0 to a capability-authorized NIC driver.
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct VirtioMmioLayout {
    pub common_off: u32,
    pub notify_off: u32,
    pub notify_mult: u32,
    pub device_off: u32,
}

/// Capability rights (matching `kernel_model` bit definitions).
pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_EXEC: u32 = 1 << 2;
pub const RIGHT_GRANT: u32 = 1 << 3;
pub const RIGHT_DMA: u32 = 1 << 4;
pub const RIGHT_IO_PORT: u32 = 1 << 5;
pub const RIGHT_CONSOLE: u32 = 1 << 6;

/// Well-known PIDs spawned by Ring 0 at boot.
pub const PID_NIC_DRIVER: u64 = 1;
pub const PID_CONNTRACK: u64 = 2;
pub const PID_POSIX_SANDBOX: u64 = 3;
pub const PID_FAULT_PROBE: u64 = 4;
