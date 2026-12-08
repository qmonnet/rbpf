// SPDX-License-Identifier: (Apache-2.0 OR MIT)

extern crate rbpf;

use rbpf::assembler::assemble;
use rbpf::ebpf::{self, Insn};
use rbpf::{Error, VerifierError};

#[cfg(all(not(windows), not(feature = "std")))]
mod exec_memory;
#[cfg(all(not(windows), not(feature = "std")))]
use exec_memory::alloc_exec_memory;

/// Memory buffer aligned for 64-bit atomic operations. Plain byte arrays have no alignment
/// guarantee, and atomic operations on unaligned addresses are rejected by the interpreter.
#[repr(C, align(8))]
struct Aligned<const N: usize>([u8; N]);

/// Memory buffer aligned on a 64-byte cache line. Misaligned atomic operations crossing a cache
/// line are split locks on x86: the kernel may log a warning and slow the process down, or kill it
/// with SIGBUS if split lock detection is set to fatal.
#[cfg(all(target_has_atomic = "64", target_arch = "x86_64", not(windows)))]
#[repr(C, align(64))]
struct CacheLineAligned<const N: usize>([u8; N]);

#[test]
fn test_interpreter_xadd_w() {
    // r1 points to the provided memory buffer in EbpfVmRaw.
    // *(u32 *)(r1 + 0) += 5
    let insns = [
        Insn { opc: ebpf::MOV32_IMM, dst: 2, src: 0, off: 0, imm: 5 },
        Insn { opc: ebpf::ST_W_XADD, dst: 1, src: 2, off: 0, imm: 0 },
        Insn { opc: ebpf::LD_W_REG,  dst: 0, src: 1, off: 0, imm: 0 },
        Insn { opc: ebpf::EXIT,      dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 8]);
    mem.0[..4].copy_from_slice(&10u32.to_le_bytes());

    let vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    assert_eq!(vm.execute_program(&mut mem.0).unwrap(), 15);
}

#[test]
fn test_interpreter_xadd_w_unaligned() {
    // *(u32 *)(r1 + 1) is not naturally aligned.
    let insns = [
        Insn { opc: ebpf::MOV32_IMM, dst: 2, src: 0, off: 0, imm: 5 },
        Insn { opc: ebpf::ST_W_XADD, dst: 1, src: 2, off: 1, imm: 0 },
        Insn { opc: ebpf::EXIT,      dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 8]);
    mem.0[1..5].copy_from_slice(&42u32.to_le_bytes());
    let initial = mem.0;

    let vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    let result = vm.execute_program(&mut mem.0);
    assert!(result.is_err());
    assert_eq!(mem.0, initial);
    #[cfg(feature = "std")]
    assert!(result.unwrap_err().to_string().contains("unaligned atomic XADD"));
}

#[cfg(target_has_atomic = "64")]
#[test]
fn test_interpreter_xadd_dw_unaligned() {
    let insns = [
        Insn { opc: ebpf::MOV64_IMM,  dst: 2, src: 0, off: 0, imm: 7 },
        Insn { opc: ebpf::ST_DW_XADD, dst: 1, src: 2, off: 1, imm: 0 },
        Insn { opc: ebpf::EXIT,       dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 16]);
    mem.0[1..9].copy_from_slice(&42u64.to_le_bytes());
    let initial = mem.0;

    let vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    let result = vm.execute_program(&mut mem.0);
    assert!(result.is_err());
    assert_eq!(mem.0, initial);
    #[cfg(feature = "std")]
    assert!(result.unwrap_err().to_string().contains("unaligned atomic XADD"));
}

#[cfg(target_has_atomic = "64")]
#[test]
fn test_interpreter_xadd_dw() {
    // *(u64 *)(r1 + 0) += 7
    let insns = [
        Insn { opc: ebpf::MOV64_IMM,  dst: 2, src: 0, off: 0, imm: 7 },
        Insn { opc: ebpf::ST_DW_XADD, dst: 1, src: 2, off: 0, imm: 0 },
        Insn { opc: ebpf::LD_DW_REG,  dst: 0, src: 1, off: 0, imm: 0 },
        Insn { opc: ebpf::EXIT,       dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 16]);
    mem.0[..8].copy_from_slice(&10u64.to_le_bytes());

    let vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    assert_eq!(vm.execute_program(&mut mem.0).unwrap(), 17);
}

#[cfg(all(target_has_atomic = "64", target_arch = "x86_64", not(windows)))]
#[test]
fn test_jit_xadd_w_dw() {
    // Run both instructions through JIT as well (x86_64 only).
    let insns = [
        Insn { opc: ebpf::MOV32_IMM,  dst: 2, src: 0, off: 0, imm: 5 },
        Insn { opc: ebpf::ST_W_XADD,  dst: 1, src: 2, off: 0, imm: 0 },
        Insn { opc: ebpf::MOV64_IMM,  dst: 2, src: 0, off: 0, imm: 7 },
        Insn { opc: ebpf::ST_DW_XADD, dst: 1, src: 2, off: 8, imm: 0 },
        Insn { opc: ebpf::LD_DW_REG,  dst: 0, src: 1, off: 8, imm: 0 },
        Insn { opc: ebpf::EXIT,       dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 32]);
    mem.0[..4].copy_from_slice(&10u32.to_le_bytes());
    mem.0[8..16].copy_from_slice(&10u64.to_le_bytes());

    let mut vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    #[cfg(all(not(windows), not(feature = "std")))]
    let mut exec_mem = alloc_exec_memory();
    #[cfg(all(not(windows), not(feature = "std")))]
    vm.set_jit_exec_memory(&mut exec_mem).unwrap();
    vm.jit_compile().unwrap();
    unsafe {
        assert_eq!(vm.execute_program_jit(&mut mem.0).unwrap(), 17);
    }
    assert_eq!(u32::from_le_bytes(mem.0[..4].try_into().unwrap()), 15);
}

// Atomic operations must be naturally aligned. Without register tracking, the verifier can only
// check accesses through r10, which is always 8-byte aligned.
#[test]
fn test_verifier_err_unaligned_stack_xadd() {
    for (asm, off, alignment) in [
        ("stxxaddw [r10-6], r1", -6, 4),
        ("stxxaddw [r10-1], r1", -1, 4),
        ("stxxadddw [r10-4], r1", -4, 8),
        ("stxxadddw [r10-12], r1", -12, 8),
    ] {
        let prog = assemble(&format!("mov r1, 1\n{asm}\nexit")).unwrap();
        match rbpf::EbpfVmNoData::new(Some(&prog)) {
            Err(Error::Verifier(VerifierError::UnalignedStackAtomic {
                insn_ptr: 1,
                off: o,
                alignment: a,
            })) => assert_eq!((o, a), (off, alignment), "{asm}"),
            Err(e) => panic!("{asm}: unexpected error: {e:?}"),
            Ok(_) => panic!("{asm}: unexpectedly accepted"),
        }
    }
}

#[test]
fn test_verifier_aligned_stack_xadd() {
    for asm in [
        "stxxaddw [r10-4], r1",
        "stxxaddw [r10-8], r1",
        "stxxadddw [r10-8], r1",
        "stxxadddw [r10-16], r1",
        // Not through r10: the verifier cannot tell, alignment is checked at runtime.
        "stxxaddw [r2+1], r1",
        "stxxadddw [r2+4], r1",
    ] {
        let prog = assemble(&format!("mov r1, 1\n{asm}\nexit")).unwrap();
        assert!(rbpf::EbpfVmNoData::new(Some(&prog)).is_ok(), "{asm}");
    }
}

#[test]
fn test_interpreter_xadd_unaligned_stack_via_copy() {
    // The verifier rejects misaligned atomic operations through r10, but not through a copy of
    // r10: the access is caught at runtime.
    let insns = [
        Insn { opc: ebpf::MOV64_REG, dst: 1, src: 10, off: 0,  imm: 0 },
        Insn { opc: ebpf::MOV64_IMM, dst: 2, src: 0,  off: 0,  imm: 1 },
        Insn { opc: ebpf::ST_W_XADD, dst: 1, src: 2,  off: -6, imm: 0 },
        Insn { opc: ebpf::EXIT,      dst: 0, src: 0,  off: 0,  imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    let mut mem = Aligned([0u8; 8]);
    let vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    let result = vm.execute_program(&mut mem.0);
    assert!(result.is_err());
    #[cfg(feature = "std")]
    assert!(result.unwrap_err().to_string().contains("unaligned atomic XADD"));
}

#[cfg(all(target_has_atomic = "64", target_arch = "x86_64", not(windows)))]
#[test]
fn test_jit_xadd_unaligned_performed() {
    // Known limitation: the x86_64 JIT has no runtime alignment check, and performs misaligned
    // atomic operations that the verifier cannot detect (x86 supports them). The interpreter
    // returns an error instead.
    let insns = [
        Insn { opc: ebpf::MOV32_IMM,  dst: 2, src: 0, off: 0, imm: 5 },
        Insn { opc: ebpf::ST_W_XADD,  dst: 1, src: 2, off: 1, imm: 0 },
        Insn { opc: ebpf::MOV64_IMM,  dst: 2, src: 0, off: 0, imm: 7 },
        Insn { opc: ebpf::ST_DW_XADD, dst: 1, src: 2, off: 12, imm: 0 },
        Insn { opc: ebpf::MOV32_IMM,  dst: 0, src: 0, off: 0, imm: 0 },
        Insn { opc: ebpf::EXIT,       dst: 0, src: 0, off: 0, imm: 0 },
    ];
    let prog = insns.iter().flat_map(|i| i.to_array()).collect::<Vec<u8>>();

    // Keep both misaligned accesses within a single cache line, to avoid split locks.
    let mut mem = CacheLineAligned([0u8; 32]);
    mem.0[1..5].copy_from_slice(&10u32.to_le_bytes());
    mem.0[12..20].copy_from_slice(&10u64.to_le_bytes());

    let mut vm = rbpf::EbpfVmRaw::new(Some(&prog)).unwrap();
    #[cfg(all(not(windows), not(feature = "std")))]
    let mut exec_mem = alloc_exec_memory();
    #[cfg(all(not(windows), not(feature = "std")))]
    vm.set_jit_exec_memory(&mut exec_mem).unwrap();
    vm.jit_compile().unwrap();
    unsafe {
        assert_eq!(vm.execute_program_jit(&mut mem.0).unwrap(), 0);
    }
    assert_eq!(u32::from_le_bytes(mem.0[1..5].try_into().unwrap()), 15);
    assert_eq!(u64::from_le_bytes(mem.0[12..20].try_into().unwrap()), 17);
}
