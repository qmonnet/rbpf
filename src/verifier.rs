// SPDX-License-Identifier: (Apache-2.0 OR MIT)
// Derived from uBPF <https://github.com/iovisor/ubpf>
// Copyright 2015 Big Switch Networks, Inc
//      (uBPF: safety checks, originally in C)
// Copyright 2016 6WIND S.A. <quentin.monnet@6wind.com>
//      (Translation to Rust)

// This “verifier” performs simple checks when the eBPF program is loaded into the VM (before it is
// interpreted or JIT-compiled). It has nothing to do with the much more elaborated verifier inside
// Linux kernel. There is no verification regarding the program flow control (should be a Direct
// Acyclic Graph) or the consistency for registers usage (the verifier of the kernel assigns types
// to the registers and is much stricter).
//
// On the other hand, rbpf is not expected to run in kernel space.
//
// Improving the verifier would be nice, but this is not trivial (and Linux kernel is under GPL
// license, so we cannot copy it).
//
// Contrary to the verifier of the Linux kernel, this one does not modify the bytecode at all.

use crate::ebpf;
use crate::error::VerifierError;

fn check_prog_len(prog: &[u8]) -> Result<(), VerifierError> {
    if !prog.len().is_multiple_of(ebpf::INSN_SIZE) {
        return Err(VerifierError::InvalidProgLen {
            insn_size: ebpf::INSN_SIZE,
            len: prog.len(),
        });
    }
    if prog.len() > ebpf::PROG_MAX_SIZE {
        return Err(VerifierError::ProgTooLong {
            max: ebpf::PROG_MAX_INSNS,
            len: prog.len() / ebpf::INSN_SIZE,
        });
    }

    if prog.is_empty() {
        return Err(VerifierError::EmptyProg);
    }
    // The last instruction must be one that never falls through: EXIT, or an unconditional jump.
    // Conditional jumps and calls would let execution run past the end of the program.
    let last_opc = ebpf::get_insn(prog, (prog.len() / ebpf::INSN_SIZE) - 1).opc;
    if last_opc != ebpf::EXIT && last_opc != ebpf::JA {
        return Err(VerifierError::MissingExit);
    }

    Ok(())
}

fn check_imm_endian(insn: &ebpf::Insn, insn_ptr: usize) -> Result<(), VerifierError> {
    match insn.imm {
        16 | 32 | 64 => Ok(()),
        _ => Err(VerifierError::InvalidEndianSize { insn_ptr }),
    }
}

// As in the Linux kernel, reject legacy packet loads (LD_ABS_* and LD_IND_*) using reserved fields:
// the result always goes to R0, the offset field is unused, LD_ABS_* has no source register, and
// the 64-bit size is not supported.
fn check_ld_abs_ind(insn: &ebpf::Insn, insn_ptr: usize) -> Result<(), VerifierError> {
    let is_abs = insn.opc & 0xe0 == ebpf::BPF_ABS;
    let is_dw = insn.opc & 0x18 == ebpf::BPF_DW;
    if insn.dst != 0 || insn.off != 0 || is_dw || (is_abs && insn.src != 0) {
        return Err(VerifierError::LdAbsIndReservedFields { insn_ptr });
    }
    Ok(())
}

fn check_load_dw(prog: &[u8], insn_ptr: usize) -> Result<(), VerifierError> {
    // We know we can reach next insn since we enforce an EXIT insn at the end of program, while
    // this function should be called only for LD_DW insn, that cannot be last in program.
    let next_insn = ebpf::get_insn(prog, insn_ptr + 1);
    if next_insn.opc != 0 {
        return Err(VerifierError::IncompleteLdDw { insn_ptr });
    }

    // A non-zero src field selects one of the other 64-bit immediate instructions (map or
    // variable address loads, for example), which rbpf does not support: reject them rather than
    // loading the raw immediate. The offset field, and all fields of the second slot except imm,
    // are reserved.
    let insn = ebpf::get_insn(prog, insn_ptr);
    if insn.src != 0
        || insn.off != 0
        || next_insn.dst != 0
        || next_insn.src != 0
        || next_insn.off != 0
    {
        return Err(VerifierError::ReservedFields {
            insn_name: "LD_DW_IMM",
            insn_ptr,
        });
    }

    Ok(())
}

fn check_jmp_offset(prog: &[u8], insn_ptr: usize) -> Result<(), VerifierError> {
    let insn = ebpf::get_insn(prog, insn_ptr);
    if insn.off == -1 {
        return Err(VerifierError::InfiniteLoop { insn_ptr });
    }

    let dst_insn_ptr = insn_ptr as isize + 1 + insn.off as isize;
    if dst_insn_ptr < 0 || dst_insn_ptr as usize >= (prog.len() / ebpf::INSN_SIZE) {
        return Err(VerifierError::JumpOutOfCode {
            target: dst_insn_ptr,
            insn_ptr,
        });
    }

    let dst_insn = ebpf::get_insn(prog, dst_insn_ptr as usize);
    if dst_insn.opc == 0 {
        return Err(VerifierError::JumpToMiddleOfLdDw {
            target: dst_insn_ptr,
            insn_ptr,
        });
    }

    Ok(())
}

// Instructions not supported by rbpf (for example, ISA v4 instructions such as sdiv, smod or movsx)
// reuse existing opcodes with non-zero values in fields that are otherwise reserved. Reject them
// rather than silently executing them as the older instruction.
fn check_alu_reserved(insn: &ebpf::Insn, insn_ptr: usize) -> Result<(), VerifierError> {
    if insn.off != 0 {
        return Err(VerifierError::AluReservedOffset { insn_ptr });
    }
    Ok(())
}

// Reject instructions with a non-zero value in a src or imm field that they do not use (RFC 9669,
// Section 3.1). Instructions with other constraints on these fields (BPF_LD class, JA, CALL, EXIT)
// are checked separately, and so is the offset field. Must be called with a valid opcode.
fn check_unused_src_imm(insn: &ebpf::Insn, insn_ptr: usize) -> Result<(), VerifierError> {
    let is_reg = insn.opc & ebpf::BPF_X != 0;
    let (insn_name, uses_src, uses_imm) = match insn.opc & ebpf::BPF_CLS_MASK {
        ebpf::BPF_LDX => ("LDX", true, false),
        ebpf::BPF_ST => ("ST", false, true),
        ebpf::BPF_STX => ("STX", true, false),
        ebpf::BPF_ALU => match insn.opc {
            ebpf::NEG32 => ("NEG32", false, false),
            // The source bit selects the endianness, and imm holds the size.
            ebpf::LE => ("LE", false, true),
            ebpf::BE => ("BE", false, true),
            _ => ("ALU", is_reg, !is_reg),
        },
        ebpf::BPF_ALU64 => match insn.opc {
            ebpf::NEG64 => ("NEG64", false, false),
            _ => ("ALU64", is_reg, !is_reg),
        },
        ebpf::BPF_JMP => match insn.opc {
            ebpf::JA | ebpf::CALL | ebpf::EXIT => return Ok(()),
            _ => ("JMP", is_reg, !is_reg),
        },
        ebpf::BPF_JMP32 => ("JMP32", is_reg, !is_reg),
        _ => return Ok(()),
    };

    if (!uses_src && insn.src != 0) || (!uses_imm && insn.imm != 0) {
        return Err(VerifierError::ReservedFields {
            insn_name,
            insn_ptr,
        });
    }
    Ok(())
}

fn check_xadd(insn: &ebpf::Insn, size: usize, insn_ptr: usize) -> Result<(), VerifierError> {
    // Same opcode as BPF atomic stores; legacy XADD uses imm == 0.
    if insn.imm != 0 {
        return Err(VerifierError::UnsupportedAtomic { insn_ptr });
    }

    // Reject misaligned atomic operations. Without register tracking, we can only
    // tell for accesses through r10: it is read-only and always 8-byte aligned, so the alignment
    // of the access only depends on the offset. Other misaligned accesses are caught at runtime.
    if insn.dst == 10 && insn.off % size as i16 != 0 {
        return Err(VerifierError::UnalignedStackAtomic {
            insn_ptr,
            off: insn.off,
            alignment: size,
        });
    }
    Ok(())
}

fn check_registers(insn: &ebpf::Insn, store: bool, insn_ptr: usize) -> Result<(), VerifierError> {
    if insn.src > 10 {
        return Err(VerifierError::InvalidSrcRegister { insn_ptr });
    }

    match (insn.dst, store) {
        (0..=9, _) | (10, true) => Ok(()),
        (10, false) => Err(VerifierError::WriteToR10 { insn_ptr }),
        (_, _) => Err(VerifierError::InvalidDstRegister { insn_ptr }),
    }
}

pub fn check(prog: &[u8]) -> Result<(), VerifierError> {
    check_prog_len(prog)?;

    let mut insn_ptr: usize = 0;
    while insn_ptr * ebpf::INSN_SIZE < prog.len() {
        let insn = ebpf::get_insn(prog, insn_ptr);
        let mut store = false;

        let class = insn.opc & ebpf::BPF_CLS_MASK;
        if class == ebpf::BPF_ALU || class == ebpf::BPF_ALU64 {
            check_alu_reserved(&insn, insn_ptr)?;
        }

        #[rustfmt::skip]
        #[allow(clippy::let_unit_value)] // assign, to avoid #[rustfmt::skip] on an expression
        let _ = match insn.opc {

            // BPF_LD class
            ebpf::LD_ABS_B   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_ABS_H   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_ABS_W   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_ABS_DW  => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_IND_B   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_IND_H   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_IND_W   => check_ld_abs_ind(&insn, insn_ptr)?,
            ebpf::LD_IND_DW  => check_ld_abs_ind(&insn, insn_ptr)?,

            ebpf::LD_DW_IMM  => {
                store = true;
                check_load_dw(prog, insn_ptr)?;
                insn_ptr += 1;
            },

            // BPF_LDX class
            ebpf::LD_B_REG   => {},
            ebpf::LD_H_REG   => {},
            ebpf::LD_W_REG   => {},
            ebpf::LD_DW_REG  => {},

            // BPF_ST class
            ebpf::ST_B_IMM   => store = true,
            ebpf::ST_H_IMM   => store = true,
            ebpf::ST_W_IMM   => store = true,
            ebpf::ST_DW_IMM  => store = true,

            // BPF_STX class
            ebpf::ST_B_REG   => store = true,
            ebpf::ST_H_REG   => store = true,
            ebpf::ST_W_REG   => store = true,
            ebpf::ST_DW_REG  => store = true,
            ebpf::ST_W_XADD  => {
                check_xadd(&insn, 4, insn_ptr)?;
                store = true;
            },
            ebpf::ST_DW_XADD => {
                check_xadd(&insn, 8, insn_ptr)?;
                store = true;
            },

            // BPF_ALU class
            ebpf::ADD32_IMM  => {},
            ebpf::ADD32_REG  => {},
            ebpf::SUB32_IMM  => {},
            ebpf::SUB32_REG  => {},
            ebpf::MUL32_IMM  => {},
            ebpf::MUL32_REG  => {},
            ebpf::DIV32_IMM  => {},
            ebpf::DIV32_REG  => {},
            ebpf::OR32_IMM   => {},
            ebpf::OR32_REG   => {},
            ebpf::AND32_IMM  => {},
            ebpf::AND32_REG  => {},
            ebpf::LSH32_IMM  => {},
            ebpf::LSH32_REG  => {},
            ebpf::RSH32_IMM  => {},
            ebpf::RSH32_REG  => {},
            ebpf::NEG32      => {},
            ebpf::MOD32_IMM  => {},
            ebpf::MOD32_REG  => {},
            ebpf::XOR32_IMM  => {},
            ebpf::XOR32_REG  => {},
            ebpf::MOV32_IMM  => {},
            ebpf::MOV32_REG  => {},
            ebpf::ARSH32_IMM => {},
            ebpf::ARSH32_REG => {},
            ebpf::LE         => { check_imm_endian(&insn, insn_ptr)?; },
            ebpf::BE         => { check_imm_endian(&insn, insn_ptr)?; },

            // BPF_ALU64 class
            ebpf::ADD64_IMM  => {},
            ebpf::ADD64_REG  => {},
            ebpf::SUB64_IMM  => {},
            ebpf::SUB64_REG  => {},
            ebpf::MUL64_IMM  => {},
            ebpf::MUL64_REG  => {},
            ebpf::DIV64_IMM  => {},
            ebpf::DIV64_REG  => {},
            ebpf::OR64_IMM   => {},
            ebpf::OR64_REG   => {},
            ebpf::AND64_IMM  => {},
            ebpf::AND64_REG  => {},
            ebpf::LSH64_IMM  => {},
            ebpf::LSH64_REG  => {},
            ebpf::RSH64_IMM  => {},
            ebpf::RSH64_REG  => {},
            ebpf::NEG64      => {},
            ebpf::MOD64_IMM  => {},
            ebpf::MOD64_REG  => {},
            ebpf::XOR64_IMM  => {},
            ebpf::XOR64_REG  => {},
            ebpf::MOV64_IMM  => {},
            ebpf::MOV64_REG  => {},
            ebpf::ARSH64_IMM => {},
            ebpf::ARSH64_REG => {},

            // BPF_JMP class
            ebpf::JA         => {
                if insn.dst != 0 || insn.src != 0 || insn.imm != 0 {
                    return Err(VerifierError::ReservedFields { insn_name: "JA", insn_ptr });
                }
                check_jmp_offset(prog, insn_ptr)?;
            },
            ebpf::JEQ_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JEQ_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGT_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGT_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGE_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGE_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLT_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLT_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLE_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLE_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSET_IMM   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSET_REG   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JNE_IMM    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JNE_REG    => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGT_IMM   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGT_REG   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGE_IMM   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGE_REG   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLT_IMM   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLT_REG   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLE_IMM   => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLE_REG   => { check_jmp_offset(prog, insn_ptr)?; },

            // BPF_JMP32 class
            ebpf::JEQ_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JEQ_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGT_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGT_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGE_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JGE_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLT_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLT_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLE_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JLE_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSET_IMM32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSET_REG32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JNE_IMM32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JNE_REG32  => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGT_IMM32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGT_REG32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGE_IMM32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSGE_REG32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLT_IMM32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLT_REG32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLE_IMM32 => { check_jmp_offset(prog, insn_ptr)?; },
            ebpf::JSLE_REG32 => { check_jmp_offset(prog, insn_ptr)?; },

            ebpf::CALL       => {
                if insn.dst != 0 || insn.off != 0 {
                    return Err(VerifierError::ReservedFields { insn_name: "CALL", insn_ptr });
                }
                let src = insn.src;
                match src {
                    0 => {}
                    1 => {
                        let dst_insn_ptr = insn_ptr as isize + 1 + insn.imm as isize;
                        if dst_insn_ptr < 0 || dst_insn_ptr as usize >= (prog.len() / ebpf::INSN_SIZE) {
                            return Err(VerifierError::CallOutOfCode { target: dst_insn_ptr, insn_ptr });
                        }
                        if ebpf::get_insn(prog, dst_insn_ptr as usize).opc == 0 {
                            return Err(VerifierError::CallToMiddleOfLdDw { target: dst_insn_ptr, insn_ptr });
                        }
                    }
                    _ => return Err(VerifierError::UnsupportedCallType { src, insn_ptr }),
                }
            },
            ebpf::TAIL_CALL  => return Err(VerifierError::TailCallUnsupported { insn_ptr }),
            ebpf::EXIT       => {
                if insn.dst != 0 || insn.src != 0 || insn.off != 0 || insn.imm != 0 {
                    return Err(VerifierError::ReservedFields { insn_name: "EXIT", insn_ptr });
                }
            },

            _                => {
                return Err(VerifierError::UnknownOpcode { opcode: insn.opc, insn_ptr });
            },
        };

        check_unused_src_imm(&insn, insn_ptr)?;
        check_registers(&insn, store, insn_ptr)?;

        insn_ptr += 1;
    }

    // insn_ptr should now be equal to number of instructions.
    if insn_ptr != prog.len() / ebpf::INSN_SIZE {
        return Err(VerifierError::JumpedOutOfCode { insn_ptr });
    }

    Ok(())
}
