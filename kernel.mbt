///|
/// `f4ah6o/kernel` — Lightweight, high-throughput Linux-ABI microkernel in Pure MoonBit.
/// Public facade re-exporting core types and convenience constructors.

///|
pub type Kernel = @core.Kernel

///|
pub type GuestMem = @mem.GuestMem

///|
pub type VmaAllocator = @mem.VmaAllocator

///|
pub type StepResult = @core.StepResult

///|
pub type SyscallReq = @core.SyscallReq

///|
pub type MemFs = @vfs.MemFs

///|
pub type Process = @proc.Process

///|
pub type WaitReason = @proc.WaitReason

///|
pub type LoadedElf = @loader.LoadedElf

///|
pub type LoadedWasm = @loader.LoadedWasm

///|
pub type BinaryFormat = @loader.BinaryFormat

///|
pub type Rv32Cpu = @exec.Rv32Cpu

///|
pub type RunOutcome = @exec.RunOutcome

///|
pub type BrowserRuntime = @browser.BrowserRuntime

///|
/// Create a new microkernel instance.
pub fn new_kernel(
  realtime_ns~ : Int64 = 1_700_000_000_000_000_000L,
  rng_seed~ : Int64 = 0x2545_F491_4F6C_DD1DL,
) -> Kernel {
  @core.Kernel::new(realtime_ns~, rng_seed~)
}

///|
/// Create a new flat zero-copy guest linear memory.
pub fn new_guest_mem(
  size : Int32,
  max_size~ : Int32 = 64 * 1024 * 1024,
) -> GuestMem {
  @mem.GuestMem::new(size, max_size~)
}

///|
/// Create a browser ES Module + SharedArrayBuffer runtime facade.
pub fn new_browser_runtime(
  mem_size~ : Int32 = 2 * 1024 * 1024,
  slot_addr~ : Int32 = 0x1000,
) -> BrowserRuntime {
  @browser.BrowserRuntime::new(mem_size~, slot_addr~)
}

///|
/// Convenience helper returning the `riscv32` syscall number for `SYS_GETPID`.
pub fn abi_sys_getpid() -> Int32 {
  @abi.SYS_GETPID
}
