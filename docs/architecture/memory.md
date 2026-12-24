# Sparse Copy-on-Write Memory & Software TLB (`mem/`, `exec/rv32_paged.mbt`)

## Problem Solved

The pre-CoW architecture allocated a flat contiguous 4 MiB `FixedArray[Byte]` per `GuestMem`, limiting a 7.8 GiB host to ~376 booted `msh` instances (~4.16 MiB/machine).

## Sparse 4 KiB CoW `GuestMem`

- **4 KiB Page Granularity (`PAGE_SIZE = 4096`)**: Virtual address space (default 4 MiB, 1,024 page slots) is represented as a sparse page table of `Option[PageEntry]` rather than a contiguous buffer.
- **Zero-Page Deduplication**: Unwritten pages are `None` (0 bytes allocated). Reads return zeros without allocating a page.
- **Copy-on-Write (`shared : Bool`)**:
  - `GuestMem::snapshot()` marks all committed pages as shared (`shared = true`) and captures a compact list of `(page_idx, FixedArray[Byte])` pairs.
  - `GuestMem::from_snapshot()` shares the exact same `FixedArray[Byte]` page frames read-only (`private_pages = 0`).
  - On the first guest write to a shared page, `ensure_writable_page()` allocates a fresh 4 KiB page, copies the 4 KiB frame, marks it private (`shared = false`), and increments `cow_faults`.
- **Register-Resident Software TLB (`exec/rv32_paged.mbt`)**:
  - `Rv32Cpu` caches the last fetched instruction page, last read data page, and last writable data page in direct local/struct slots so hot RV32IMAC loops avoid repeated page-table lookups while still triggering CoW faults cleanly on first write.

## Measured Memory Impact

- Frozen `/bin/msh` template: **3 committed pages** (12 KiB shared read-only across all forks).
- 1,000,000 idle Level 3 `msh` machines: **3,000,000 logical committed pages**, **3,000,000 shared**, **0 private**, **0 CoW faults**, **3.34 KiB actual host RSS/machine** (down from 4,255 KiB/machine — **1,274× reduction**).
- 100 active writers inside a 1,000,000-machine pool: **exact 100 private pages and 100 CoW faults** (1 page per active machine; untouched machines retain 0 private pages).
