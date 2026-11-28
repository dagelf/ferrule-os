use core::arch::asm;
use core::fmt;

use crate::smp::SpinLock;

const COM1: u16 = 0x3F8;
static SERIAL_LOCK: SpinLock = SpinLock::new();

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    val
}

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00); // Disable interrupts
        outb(COM1 + 3, 0x80); // Enable DLAB
        outb(COM1 + 0, 0x01); // 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // FIFO
        outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

fn write_byte_unlocked(b: u8) {
    unsafe {
        while (inb(COM1 + 5) & 0x20) == 0 {}
        outb(COM1, b);
    }
}

pub fn write_bytes(bytes: &[u8]) {
    let _g = SERIAL_LOCK.lock();
    for &b in bytes {
        if b == b'\n' {
            write_byte_unlocked(b'\r');
        }
        write_byte_unlocked(b);
    }
}

pub struct SerialWriter;

impl fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if b == b'\n' {
                write_byte_unlocked(b'\r');
            }
            write_byte_unlocked(b);
        }
        Ok(())
    }
}

pub fn with_lock<F: FnOnce(&mut SerialWriter)>(f: F) {
    let _g = SERIAL_LOCK.lock();
    let mut w = SerialWriter;
    f(&mut w);
}

#[macro_export]
macro_rules! kprintln {
    ($($arg:tt)*) => {{
        $crate::serial::with_lock(|w| {
            use core::fmt::Write;
            let _ = core::writeln!(w, $($arg)*);
        });
    }};
}

/// Exit QEMU cleanly via isa-debug-exit device (port 0xF4).
pub fn qemu_exit(code: u32) -> ! {
    unsafe {
        asm!("out dx, eax", in("dx") 0xF4u16, in("eax") code, options(nomem, nostack));
        loop {
            asm!("hlt", options(nomem, nostack));
        }
    }
}
