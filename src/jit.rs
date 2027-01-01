// SPDX-License-Identifier: (Apache-2.0 OR MIT)
// Derived from uBPF <https://github.com/iovisor/ubpf>
// Copyright 2015 Big Switch Networks, Inc
//      (uBPF: JIT algorithm, originally in C)
// Copyright 2016 6WIND S.A. <quentin.monnet@6wind.com>
//      (Translation to Rust, MetaBuff addition)

#![allow(clippy::single_match)]

use crate::error::{InterpreterError, JitError};
use crate::{Error, HashMap, StackUsage, Vec, ebpf, vec};
use core::fmt::Error as FormatterError;
use core::fmt::Formatter;
use core::mem;
use core::ops::{Index, IndexMut};
use core::ptr;

// System V returns the program's full u64 in RAX and the error status in RDX.
// Encode the failing call as pc + 1 so that zero always means success.
#[repr(C)]
pub(crate) struct MachineResult {
    value: u64,
    depth_error_pc_plus_one: u64,
}

impl MachineResult {
    pub(crate) fn into_result(self) -> Result<u64, Error> {
        match self.depth_error_pc_plus_one {
            0 => Ok(self.value),
            pc => Err(InterpreterError::CallDepthExceeded {
                max: ebpf::MAX_CALL_DEPTH,
                insn_ptr: (pc - 1) as usize,
            }
            .into()),
        }
    }
}

type MachineCode =
    unsafe extern "C" fn(*mut u8, usize, *mut u8, usize, usize, usize) -> MachineResult;

const PAGE_SIZE: usize = 4096;

fn round_up_to_page(size: usize) -> usize {
    (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

// Native stack space allocated by the prologue for the eBPF stack. The stack must be 16-byte
// aligned when the program calls a helper function, as required by the System V ABI. This holds
// because the return address of the host's call, six saved registers, two frame metadata words,
// and the return address of the call to the program body take 80 bytes in total, and STACK_SIZE
// is a multiple of 16.
const NATIVE_STACK_ALLOC: i32 = ebpf::STACK_SIZE as i32;
const _: () = assert!(NATIVE_STACK_ALLOC % 16 == 0);

// Special values for target_pc in struct Jump
const TARGET_OFFSET: isize = ebpf::PROG_MAX_INSNS as isize;
const TARGET_PC_EXIT: isize = TARGET_OFFSET + 1;
const TARGET_PC_OOB: isize = TARGET_OFFSET + 2;
const TARGET_PC_UNWIND: isize = TARGET_OFFSET + 3;
const TARGET_PC_RESTORE: isize = TARGET_OFFSET + 4;

// Each native call places two words above its return address. The stack bottom
// stays fixed across calls, while the frame size belongs to the current function.
const FRAME_SIZE_OFFSET: i32 = 8;
const STACK_BOTTOM_OFFSET: i32 = 16;
const FRAME_METADATA_SIZE: i32 = 16;

// Count native stack bytes below the eBPF stack bottom. The entry call pushes
// a return address after the metadata. Each emit_local_call also saves R6-R10.
const ENTRY_FRAME_SIZE: i32 = FRAME_METADATA_SIZE + 8;
const LOCAL_FRAME_SIZE: i32 = 5 * 8 + ENTRY_FRAME_SIZE;
const CALL_DEPTH_LIMIT: i32 = ENTRY_FRAME_SIZE + ebpf::MAX_CALL_DEPTH as i32 * LOCAL_FRAME_SIZE;

#[derive(Copy, Clone)]
enum OperandSize {
    S8 = 8,
    S16 = 16,
    S32 = 32,
    S64 = 64,
}

// Registers
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;
const R11: u8 = 11;
const R12: u8 = 12;
const R13: u8 = 13;
const R14: u8 = 14;
const R15: u8 = 15;

const REGISTER_MAP_SIZE: usize = 11;
const REGISTER_MAP: [u8; REGISTER_MAP_SIZE] = [
    RAX, // 0  return value
    RDI, // 1  arg 1
    RSI, // 2  arg 2
    RDX, // 3  arg 3
    R9,  // 4  arg 4
    R8,  // 5  arg 5
    RBX, // 6  callee-saved
    R13, // 7  callee-saved
    R14, // 8  callee-saved
    R15, // 9  callee-saved
    RBP, // 10 stack pointer
         // R10 and R11 are used to compute store a constant pointer to mem and to compute offset for
         // LD_ABS_* and LD_IND_* operations, and R12 holds the length of mem for bounds checks on
         // these operations, so they are not mapped to any eBPF register.
];

// Return the x86 register for the given eBPF register
fn map_register(r: u8) -> u8 {
    assert!(r < REGISTER_MAP_SIZE as u8);
    REGISTER_MAP[(r % REGISTER_MAP_SIZE as u8) as usize]
}

macro_rules! emit_bytes {
    ( $mem:ident, $data:tt, $t:ty ) => {{
        let size = mem::size_of::<$t>() as usize;
        if $mem.write_enabled {
            assert!($mem.offset + size <= $mem.contents.len());
            unsafe {
                let ptr = $mem.contents.as_mut_ptr().add($mem.offset) as *mut $t;
                ptr.write_unaligned($data);
            }
        }
        $mem.offset += size;
    }};
}

#[derive(Debug)]
struct Jump {
    offset_loc: usize,
    target_pc: isize,
}

struct JitCompiler<'a> {
    stack_usage: &'a StackUsage,
    pc_locs: Vec<usize>,
    special_targets: HashMap<isize, usize>,
    jumps: Vec<Jump>,
}

impl<'a> JitCompiler<'a> {
    fn new(stack_usage: &'a StackUsage) -> Self {
        Self {
            stack_usage,
            pc_locs: vec![],
            jumps: vec![],
            special_targets: HashMap::new(),
        }
    }

    fn emit1(&self, mem: &mut JitMemory, data: u8) {
        emit_bytes!(mem, data, u8);
    }

    fn emit2(&self, mem: &mut JitMemory, data: u16) {
        emit_bytes!(mem, data, u16);
    }

    fn emit4(&self, mem: &mut JitMemory, data: u32) {
        emit_bytes!(mem, data, u32);
    }

    fn emit8(&self, mem: &mut JitMemory, data: u64) {
        emit_bytes!(mem, data, u64);
    }

    fn emit_modrm(&self, mem: &mut JitMemory, modrm: u8, r: u8, m: u8) {
        assert_eq!((modrm | 0xc0), 0xc0);
        self.emit1(mem, (modrm & 0xc0) | ((r & 0b111) << 3) | (m & 0b111));
    }

    fn emit_modrm_reg2reg(&self, mem: &mut JitMemory, r: u8, m: u8) {
        self.emit_modrm(mem, 0xc0, r, m);
    }

    fn emit_modrm_and_displacement(&self, mem: &mut JitMemory, r: u8, m: u8, d: i32) {
        if d == 0 && (m & 0b111) != RBP {
            self.emit_modrm(mem, 0x00, r, m);
        } else if (-128..=127).contains(&d) {
            self.emit_modrm(mem, 0x40, r, m);
            self.emit1(mem, d as u8);
        } else {
            self.emit_modrm(mem, 0x80, r, m);
            self.emit4(mem, d as u32);
        }
    }

    fn basix_rex_would_set_bits(&self, w: u8, src: u8, dst: u8) -> bool {
        w != 0 || (src & 0b1000) != 0 || (dst & 0b1000) != 0
    }

    fn emit_rex(&self, mem: &mut JitMemory, w: u8, r: u8, x: u8, b: u8) {
        assert_eq!((w | 1), 1);
        assert_eq!((r | 1), 1);
        assert_eq!((x | 1), 1);
        assert_eq!((b | 1), 1);
        self.emit1(mem, 0x40 | (w << 3) | (r << 2) | (x << 1) | b);
    }

    // Emits a REX prefix with the top bit of src and dst.
    // Skipped if no bits would be set.
    fn emit_basic_rex(&self, mem: &mut JitMemory, w: u8, src: u8, dst: u8) {
        if self.basix_rex_would_set_bits(w, src, dst) {
            let is_masked = |val, mask| match val & mask {
                0 => 0,
                _ => 1,
            };
            self.emit_rex(mem, w, is_masked(src, 8), 0, is_masked(dst, 8));
        }
    }

    fn emit_push(&self, mem: &mut JitMemory, r: u8) {
        self.emit_basic_rex(mem, 0, 0, r);
        self.emit1(mem, 0x50 | (r & 0b111));
    }

    fn emit_pop(&self, mem: &mut JitMemory, r: u8) {
        self.emit_basic_rex(mem, 0, 0, r);
        self.emit1(mem, 0x58 | (r & 0b111));
    }

    // REX prefix and ModRM byte
    // We use the MR encoding when there is a choice
    // 'src' is often used as an opcode extension
    fn emit_alu32(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8) {
        self.emit_basic_rex(mem, 0, src, dst);
        self.emit1(mem, op);
        self.emit_modrm_reg2reg(mem, src, dst);
    }

    // REX prefix, ModRM byte, and 32-bit immediate
    fn emit_alu32_imm32(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8, imm: i32) {
        self.emit_alu32(mem, op, src, dst);
        self.emit4(mem, imm as u32);
    }

    // REX prefix, ModRM byte, and 8-bit immediate
    fn emit_alu32_imm8(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8, imm: i8) {
        self.emit_alu32(mem, op, src, dst);
        self.emit1(mem, imm as u8);
    }

    // REX.W prefix and ModRM byte
    // We use the MR encoding when there is a choice
    // 'src' is often used as an opcode extension
    fn emit_alu64(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8) {
        self.emit_basic_rex(mem, 1, src, dst);
        self.emit1(mem, op);
        self.emit_modrm_reg2reg(mem, src, dst);
    }

    // REX.W prefix, ModRM byte, and 32-bit immediate
    fn emit_alu64_imm32(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8, imm: i32) {
        self.emit_alu64(mem, op, src, dst);
        self.emit4(mem, imm as u32);
    }

    // REX.W prefix, ModRM byte, and 8-bit immediate
    fn emit_alu64_imm8(&self, mem: &mut JitMemory, op: u8, src: u8, dst: u8, imm: i8) {
        self.emit_alu64(mem, op, src, dst);
        self.emit1(mem, imm as u8);
    }

    // Register to register mov
    fn emit_mov(&self, mem: &mut JitMemory, src: u8, dst: u8) {
        self.emit_alu64(mem, 0x89, src, dst);
    }

    fn emit_cmp_imm32(&self, mem: &mut JitMemory, dst: u8, imm: i32) {
        self.emit_alu64_imm32(mem, 0x81, 7, dst, imm);
    }

    fn emit_cmp(&self, mem: &mut JitMemory, src: u8, dst: u8) {
        self.emit_alu64(mem, 0x39, src, dst);
    }

    fn emit_cmp32_imm32(&self, mem: &mut JitMemory, dst: u8, imm: i32) {
        self.emit_alu32_imm32(mem, 0x81, 7, dst, imm);
    }

    fn emit_cmp32(&self, mem: &mut JitMemory, src: u8, dst: u8) {
        self.emit_alu32(mem, 0x39, src, dst);
    }

    // Load [src + offset] into dst
    fn emit_load(&self, mem: &mut JitMemory, size: OperandSize, src: u8, dst: u8, offset: i32) {
        let data = match size {
            OperandSize::S64 => 1,
            _ => 0,
        };
        self.emit_basic_rex(mem, data, dst, src);

        match size {
            OperandSize::S8 => {
                // movzx
                self.emit1(mem, 0x0f);
                self.emit1(mem, 0xb6);
            }
            OperandSize::S16 => {
                // movzx
                self.emit1(mem, 0x0f);
                self.emit1(mem, 0xb7);
            }
            OperandSize::S32 | OperandSize::S64 => {
                // mov
                self.emit1(mem, 0x8b);
            }
        }

        self.emit_modrm_and_displacement(mem, dst, src, offset);
    }

    // Load sign-extended immediate into register
    fn emit_load_imm(&self, mem: &mut JitMemory, dst: u8, imm: i64) {
        if imm >= i32::MIN as i64 && imm <= i32::MAX as i64 {
            self.emit_alu64_imm32(mem, 0xc7, 0, dst, imm as i32);
        } else {
            // movabs $imm,dst
            self.emit_basic_rex(mem, 1, 0, dst);
            self.emit1(mem, 0xb8 | (dst & 0b111));
            self.emit8(mem, imm as u64);
        }
    }

    // Match the interpreter's initial state for the value registers. r1 is
    // restored from the ABI packet pointer after this pass; r10 is initialized
    // from the JIT stack pointer below.
    fn initialize_bpf_value_registers(&self, mem: &mut JitMemory) {
        for reg in 0..10 {
            self.emit_load_imm(mem, map_register(reg), 0);
        }
    }

    // Store register src to [dst + offset]
    #[rustfmt::skip]
    fn emit_store(&self, mem: &mut JitMemory, size: OperandSize, src: u8, dst: u8, offset: i32) {
        match size {
            OperandSize::S16 => self.emit1(mem, 0x66), // 16-bit override
            _ => {},
        };
        let (is_s8, is_u64, rexw) = match size {
            OperandSize::S8  => (true, false, 0),
            OperandSize::S64 => (false, true, 1),
            _                => (false, false, 0),
        };
        if is_u64 || (src & 0b1000) != 0 || (dst & 0b1000) != 0 || is_s8 {
            let is_masked = | val, mask | {
                match val & mask {
                    0 => 0,
                    _ => 1
                }
            };
            self.emit_rex(mem, rexw, is_masked(src, 8), 0, is_masked(dst, 8));
        }
        match size {
            OperandSize::S8  => self.emit1(mem, 0x88),
            _                => self.emit1(mem, 0x89),
        };
        self.emit_modrm_and_displacement(mem, src, dst, offset);
    }

    // Store immediate to [dst + offset]
    #[rustfmt::skip]
    fn emit_store_imm32(&self, mem: &mut JitMemory, size: OperandSize, dst: u8, offset: i32, imm: i32) {
        match size {
            OperandSize::S16 => self.emit1(mem, 0x66), // 16-bit override
            _ => {},
        };
        match size {
            OperandSize::S64 => self.emit_basic_rex(mem, 1, 0, dst),
            _                => self.emit_basic_rex(mem, 0, 0, dst),
        };
        match size {
            OperandSize::S8  => self.emit1(mem, 0xc6),
            _                => self.emit1(mem, 0xc7),
        };
        self.emit_modrm_and_displacement(mem, 0, dst, offset);
        match size {
            OperandSize::S8  => self.emit1(mem, imm as u8),
            OperandSize::S16 => self.emit2(mem, imm as u16),
            _                => self.emit4(mem, imm as u32),
        };
    }

    fn emit_direct_jcc(&self, mem: &mut JitMemory, code: u8, offset: u32) {
        self.emit1(mem, 0x0f);
        self.emit1(mem, code);
        emit_bytes!(mem, offset, u32);
    }

    fn emit_call(&self, mem: &mut JitMemory, target: usize) {
        // TODO use direct call when possible
        self.emit_load_imm(mem, RAX, target as i64);
        // callq *%rax
        self.emit1(mem, 0xff);
        self.emit1(mem, 0xd0);
    }

    fn emit_jump_offset(&mut self, mem: &mut JitMemory, target_pc: isize) {
        let jump = Jump {
            offset_loc: mem.offset,
            target_pc,
        };
        self.jumps.push(jump);
        self.emit4(mem, 0);
    }

    fn emit_jcc(&mut self, mem: &mut JitMemory, code: u8, target_pc: isize) {
        self.emit1(mem, 0x0f);
        self.emit1(mem, code);
        self.emit_jump_offset(mem, target_pc);
    }

    fn emit_jmp(&mut self, mem: &mut JitMemory, target_pc: isize) {
        self.emit1(mem, 0xe9);
        self.emit_jump_offset(mem, target_pc);
    }

    fn set_anchor(&mut self, mem: &mut JitMemory, target: isize) {
        self.special_targets.insert(target, mem.offset);
    }

    fn emit_muldivmod(
        &mut self,
        mem: &mut JitMemory,
        pc: usize,
        opc: u8,
        src: u8,
        dst: u8,
        imm: i32,
    ) {
        let mul = (opc & ebpf::BPF_ALU_OP_MASK) == (ebpf::MUL32_IMM & ebpf::BPF_ALU_OP_MASK);
        let div = (opc & ebpf::BPF_ALU_OP_MASK) == (ebpf::DIV32_IMM & ebpf::BPF_ALU_OP_MASK);
        let modrm = (opc & ebpf::BPF_ALU_OP_MASK) == (ebpf::MOD32_IMM & ebpf::BPF_ALU_OP_MASK);
        let is64 = (opc & ebpf::BPF_CLS_MASK) == ebpf::BPF_ALU64;
        let is_reg = (opc & ebpf::BPF_X) == ebpf::BPF_X;

        if (div || mul) && !is_reg && imm == 0 {
            // Division by zero returns 0
            // Set register to 0: xor with itself
            self.emit_alu32(mem, 0x31, dst, dst);
            return;
        }
        if modrm && !is_reg && imm == 0 {
            // Modulo remainder of division by zero keeps destination register unchanged for
            // 64-bit operations. For 32-bit operations, the upper 32 bits are zeroed: mov dst32,
            // dst32 (zero-extends).
            if !is64 {
                self.emit_alu32(mem, 0x89, dst, dst);
            }
            return;
        }
        if (div || modrm) && is_reg {
            // test src,src
            if is64 {
                self.emit_alu64(mem, 0x85, src, src);
            } else {
                self.emit_alu32(mem, 0x85, src, src);
            }

            if div {
                // No division by 0: skip next instructions
                // Jump offset: emit_alu32 adds 2 to 3 bytes, emit_jmp adds 5
                let offset = match self.basix_rex_would_set_bits(0, dst, dst) {
                    true => 3 + 5,
                    false => 2 + 5,
                };
                self.emit_direct_jcc(mem, 0x85, offset);
                // Division by 0: set dst to 0 then go to next instruction
                // Set register to 0: xor with itself
                self.emit_alu32(mem, 0x31, dst, dst);
                self.emit_jmp(mem, (pc + 1) as isize);
            }
            if modrm {
                if is64 {
                    // Modulo by zero: keep destination register unchanged
                    self.emit_jcc(mem, 0x84, (pc + 1) as isize);
                } else {
                    // No modulo by 0: skip next instructions
                    // Jump offset: emit_alu32 adds 2 to 3 bytes, emit_jmp adds 5
                    let offset = match self.basix_rex_would_set_bits(0, dst, dst) {
                        true => 3 + 5,
                        false => 2 + 5,
                    };
                    self.emit_direct_jcc(mem, 0x85, offset);
                    // Modulo by 0: zero the upper 32 bits of dst (mov dst32, dst32), then go to
                    // next instruction
                    self.emit_alu32(mem, 0x89, dst, dst);
                    self.emit_jmp(mem, (pc + 1) as isize);
                }
            }
        }

        if dst != RAX {
            self.emit_push(mem, RAX);
        }
        if dst != RDX {
            self.emit_push(mem, RDX);
        }

        // Load the divisor into RCX.
        if !is_reg {
            self.emit_load_imm(mem, RCX, imm as i64);
        } else {
            self.emit_mov(mem, src, RCX);
        }

        self.emit_mov(mem, dst, RAX);

        if div || modrm {
            // Set register to 0: xor %edx,%edx
            self.emit_alu32(mem, 0x31, RDX, RDX);
        }

        if is64 {
            self.emit_rex(mem, 1, 0, 0, 0);
        }

        // mul %ecx or div %ecx
        self.emit_alu32(mem, 0xf7, if mul { 4 } else { 6 }, RCX);

        if dst != RDX {
            if modrm {
                self.emit_mov(mem, RDX, dst);
            }
            self.emit_pop(mem, RDX);
        }
        if dst != RAX {
            if div || mul {
                self.emit_mov(mem, RAX, dst);
            }
            self.emit_pop(mem, RAX);
        }
    }

    // Load for LD_ABS_* (src is None) and LD_IND_*, into RAX (eBPF R0).
    //
    // As in the Linux kernel, the offset into the packet data is a signed 32-bit value: `imm` for
    // LD_ABS_*, and the 32-bit truncation of `src + imm` for LD_IND_*. If the access is not within
    // the packet data, the program terminates and returns 0. The data is read in network byte order
    // (big-endian) and converted to host order.
    fn emit_ld_abs_ind(
        &mut self,
        mem: &mut JitMemory,
        size: OperandSize,
        src: Option<u8>,
        imm: i32,
    ) {
        // Compute the offset in R11. 32-bit operations zero the upper half of the register.
        match src {
            Some(src) => {
                self.emit_alu32(mem, 0x89, src, R11); // mov r11d, src32
                self.emit_alu32_imm32(mem, 0x81, 0, R11, imm); // add r11d, imm
            }
            None => self.emit_alu32_imm32(mem, 0xc7, 0, R11, imm), // mov r11d, imm
        }

        // The offset must be non-negative.
        self.emit_alu32(mem, 0x85, R11, R11); // test r11d, r11d
        self.emit_jcc(mem, 0x88, TARGET_PC_OOB); // js

        // The access must end within the packet data. The offset is less than 2^31 at this
        // point, so adding the access size cannot overflow.
        self.emit_mov(mem, R11, RCX);
        self.emit_alu64_imm32(mem, 0x81, 0, RCX, size as i32 / 8); // add rcx, size in bytes
        self.emit_cmp(mem, R12, RCX); // cmp rcx, r12 (mem_len)
        self.emit_jcc(mem, 0x87, TARGET_PC_OOB); // ja

        self.emit_alu64(mem, 0x01, R10, R11); // add r11, r10 (mem)
        self.emit_load(mem, size, R11, RAX, 0); // ld R0, [R11]

        // Convert from network byte order. 16-bit loads are zero-extended into EAX, and rotating
        // AX keeps the upper bits at zero.
        match size {
            OperandSize::S8 => {}
            OperandSize::S16 => {
                self.emit1(mem, 0x66); // 16-bit override
                self.emit_alu32_imm8(mem, 0xc1, 0, RAX, 8); // rol ax, 8
            }
            OperandSize::S32 | OperandSize::S64 => {
                let w = match size {
                    OperandSize::S64 => 1,
                    _ => 0,
                };
                self.emit_basic_rex(mem, w, 0, RAX);
                self.emit1(mem, 0x0f);
                self.emit1(mem, 0xc8 | (RAX & 0b111)); // bswap eax / rax
            }
        }
    }

    fn emit_local_call(&mut self, mem: &mut JitMemory, pc: usize, target_pc: isize) {
        self.emit_mov(mem, RSP, RCX);
        self.emit_load(mem, OperandSize::S64, RCX, R11, STACK_BOTTOM_OFFSET);
        self.emit_alu64(mem, 0x29, RCX, R11); // r11 = stack bottom - rsp
        self.emit_cmp_imm32(mem, R11, CALL_DEPTH_LIMIT);
        self.emit_load_imm(mem, R11, (pc + 1) as i64); // mov preserves the comparison flags
        self.emit_jcc(mem, 0x83, TARGET_PC_UNWIND); // jae

        self.emit_load(mem, OperandSize::S64, RCX, R11, FRAME_SIZE_OFFSET);
        self.emit_load(mem, OperandSize::S64, RCX, RCX, STACK_BOTTOM_OFFSET);
        self.emit_push(mem, map_register(6));
        self.emit_push(mem, map_register(7));
        self.emit_push(mem, map_register(8));
        self.emit_push(mem, map_register(9));
        // Saving R10 also supplies the alignment word for the native call.
        self.emit_push(mem, RBP);
        self.emit_alu64(mem, 0x29, R11, RBP); // sub rbp, caller frame size
        self.emit_push(mem, RCX); // original stack bottom
        self.emit_push(mem, R11); // space for the callee's frame size
        self.emit1(mem, 0xe8); // 0xe8 is the opcode for a CALL
        self.emit_jump_offset(mem, target_pc);
        self.emit_alu64_imm32(mem, 0x81, 0, RSP, FRAME_METADATA_SIZE);
        self.emit_pop(mem, RBP);
        self.emit_pop(mem, map_register(9));
        self.emit_pop(mem, map_register(8));
        self.emit_pop(mem, map_register(7));
        self.emit_pop(mem, map_register(6));
    }

    fn jit_compile(
        &mut self,
        mem: &mut JitMemory,
        prog: &[u8],
        use_mbuff: bool,
        update_data_ptr: bool,
        helpers: &HashMap<u32, ebpf::Helper>,
    ) -> Result<(), Error> {
        self.emit_push(mem, RBP);
        self.emit_push(mem, RBX);
        self.emit_push(mem, R13);
        self.emit_push(mem, R14);
        self.emit_push(mem, R15);
        self.emit_push(mem, R12);

        // RDI: mbuff
        // RSI: mbuff_len
        // RDX: mem
        // RCX: mem_len
        // R8:  mem_offset
        // R9:  mem_end_offset

        // Save mem pointer and length for use with LD_ABS_* and LD_IND_* instructions
        self.emit_mov(mem, RDX, R10);
        self.emit_mov(mem, RCX, R12);

        // r1 is mapped to RDI, so preserve the ABI mbuff pointer while the
        // complete BPF value-register set is initialized below.
        if use_mbuff {
            self.emit_mov(mem, RDI, R11);
        }

        match (use_mbuff, update_data_ptr) {
            (false, _) => {
                // The mem pointer is restored into r1 after initialization.
            }
            (true, false) => {
                // The mbuff pointer is restored into r1 after initialization.
            }
            (true, true) => {
                // We have a fixed (simulated) mbuff: update mem and mem_end offset values in it.

                // Store mem at mbuff + mem_offset. Trash R8.
                self.emit_alu64(mem, 0x01, RDI, R8); // add mbuff to mem_offset in R8
                self.emit_store(mem, OperandSize::S64, RDX, R8, 0); // set mem at mbuff + mem_offset

                // Store mem_end at mbuff + mem_end_offset. Trash R9.
                self.emit_mov(mem, RDX, R8); // copy mem into R8
                self.emit_alu64(mem, 0x01, RCX, R8); // add mem_len to mem (= mem_end)
                self.emit_alu64(mem, 0x01, RDI, R9); // add mbuff to mem_end_offset
                self.emit_store(mem, OperandSize::S64, R8, R9, 0); // store mem_end
            }
        }

        // The interpreter starts r0-r9 at zero. Do the same in the JIT before
        // restoring the ABI-defined r1 pointer. This prevents host-register
        // residue from becoming the value of an unread BPF register.
        self.initialize_bpf_value_registers(mem);

        if use_mbuff {
            self.emit_mov(mem, R11, map_register(1));
        } else {
            self.emit_mov(mem, R10, map_register(1));
        }

        // Copy stack pointer to R10
        self.emit_mov(mem, RSP, map_register(10));

        // Allocate stack space
        self.emit_alu64_imm32(mem, 0x81, 5, RSP, NATIVE_STACK_ALLOC);

        self.emit_push(mem, RSP); // original stack bottom
        self.emit_push(mem, RBP); // space for the entry function's frame size

        // Use a call to set up a place where we can land after eBPF program's
        // final EXIT call. This will make JIT of BPF EXIT call easier in the
        // presence of calls to local functions.
        self.emit1(mem, 0xe8);
        self.emit4(mem, 5);

        // We jump over this instruction in the first place; return here
        // after the eBPF program is finished executing.
        self.emit_jmp(mem, TARGET_PC_EXIT);

        self.pc_locs = vec![0; prog.len() / ebpf::INSN_SIZE + 1];

        let mut insn_ptr: usize = 0;
        while insn_ptr * ebpf::INSN_SIZE < prog.len() {
            let insn = ebpf::get_insn(prog, insn_ptr);

            self.pc_locs[insn_ptr] = mem.offset;
            // Match the interpreter even when a jump crosses a function entry.
            if let Some(frame) = self.stack_usage.stack_usage_for_local_func(insn_ptr) {
                self.emit_mov(mem, RSP, RCX);
                let size = frame.stack_usage() as i32;
                self.emit_store_imm32(mem, OperandSize::S64, RCX, FRAME_SIZE_OFFSET, size);
            }

            // A call alone can move R10 below the stack without accessing it.
            // Check the effective address of direct R10 accesses before touching
            // the native call frames below the eBPF stack.
            let stack_access = match insn.opc & ebpf::BPF_CLS_MASK {
                ebpf::BPF_LDX => insn.src == 10,
                ebpf::BPF_ST | ebpf::BPF_STX => insn.dst == 10,
                _ => false,
            };
            if stack_access {
                self.emit_mov(mem, RSP, RCX);
                self.emit_load(mem, OperandSize::S64, RCX, RCX, STACK_BOTTOM_OFFSET);
                self.emit_mov(mem, RBP, R11);
                self.emit_alu64_imm32(mem, 0x81, 0, R11, i32::from(insn.off));
                self.emit_cmp(mem, RCX, R11);
                self.emit_jcc(mem, 0x82, TARGET_PC_OOB); // jb
            }

            let dst = map_register(insn.dst);
            let src = map_register(insn.src);
            let target_pc = insn_ptr as isize + insn.off as isize + 1;

            #[rustfmt::skip]
            #[allow(clippy::let_unit_value)] // assign, to avoid #[rustfmt::skip] on an expression
            let _ = match insn.opc {

                // BPF_LD class
                // R10 is a constant pointer to mem, R12 holds its length.
                ebpf::LD_ABS_B   => self.emit_ld_abs_ind(mem, OperandSize::S8,  None, insn.imm),
                ebpf::LD_ABS_H   => self.emit_ld_abs_ind(mem, OperandSize::S16, None, insn.imm),
                ebpf::LD_ABS_W   => self.emit_ld_abs_ind(mem, OperandSize::S32, None, insn.imm),
                ebpf::LD_ABS_DW  => self.emit_ld_abs_ind(mem, OperandSize::S64, None, insn.imm),
                ebpf::LD_IND_B   => self.emit_ld_abs_ind(mem, OperandSize::S8,  Some(src), insn.imm),
                ebpf::LD_IND_H   => self.emit_ld_abs_ind(mem, OperandSize::S16, Some(src), insn.imm),
                ebpf::LD_IND_W   => self.emit_ld_abs_ind(mem, OperandSize::S32, Some(src), insn.imm),
                ebpf::LD_IND_DW  => self.emit_ld_abs_ind(mem, OperandSize::S64, Some(src), insn.imm),

                ebpf::LD_DW_IMM  => {
                    insn_ptr += 1;
                    let second_part = ebpf::get_insn(prog, insn_ptr).imm as u64;
                    let imm = (insn.imm as u32) as u64 | second_part.wrapping_shl(32);
                    self.emit_load_imm(mem, dst, imm as i64);
                }

                // BPF_LDX class
                ebpf::LD_B_REG   =>
                    self.emit_load(mem, OperandSize::S8,  src, dst, insn.off as i32),
                ebpf::LD_H_REG   =>
                    self.emit_load(mem, OperandSize::S16, src, dst, insn.off as i32),
                ebpf::LD_W_REG   =>
                    self.emit_load(mem, OperandSize::S32, src, dst, insn.off as i32),
                ebpf::LD_DW_REG  =>
                    self.emit_load(mem, OperandSize::S64, src, dst, insn.off as i32),

                // BPF_ST class
                ebpf::ST_B_IMM   =>
                    self.emit_store_imm32(mem, OperandSize::S8,  dst, insn.off as i32, insn.imm),
                ebpf::ST_H_IMM   =>
                    self.emit_store_imm32(mem, OperandSize::S16, dst, insn.off as i32, insn.imm),
                ebpf::ST_W_IMM   =>
                    self.emit_store_imm32(mem, OperandSize::S32, dst, insn.off as i32, insn.imm),
                ebpf::ST_DW_IMM  =>
                    self.emit_store_imm32(mem, OperandSize::S64, dst, insn.off as i32, insn.imm),

                // BPF_STX class
                ebpf::ST_B_REG   =>
                    self.emit_store(mem, OperandSize::S8,  src, dst, insn.off as i32),
                ebpf::ST_H_REG   =>
                    self.emit_store(mem, OperandSize::S16, src, dst, insn.off as i32),
                ebpf::ST_W_REG   =>
                    self.emit_store(mem, OperandSize::S32, src, dst, insn.off as i32),
                ebpf::ST_DW_REG  =>
                    self.emit_store(mem, OperandSize::S64, src, dst, insn.off as i32),
                ebpf::ST_W_XADD  => {
                    // Semantics: *(u32 *)(dst + off) += (u32)src
                    // No runtime alignment check: x86 supports misaligned accesses.
                    self.emit1(mem, 0xf0); // lock prefix
                    self.emit_basic_rex(mem, 0, src, dst);
                    self.emit1(mem, 0x01); // add r/m32, r32
                    self.emit_modrm_and_displacement(mem, src, dst, insn.off as i32);
                }
                ebpf::ST_DW_XADD => {
                    // Semantics: *(u64 *)(dst + off) += src
                    // No runtime alignment check: x86 supports misaligned accesses.
                    self.emit1(mem, 0xf0); // lock prefix
                    self.emit_basic_rex(mem, 1, src, dst);
                    self.emit1(mem, 0x01); // add r/m64, r64
                    self.emit_modrm_and_displacement(mem, src, dst, insn.off as i32);
                }

                // BPF_ALU class
                ebpf::ADD32_IMM  => self.emit_alu32_imm32(mem, 0x81, 0, dst, insn.imm),
                ebpf::ADD32_REG  => self.emit_alu32(mem, 0x01, src, dst),
                ebpf::SUB32_IMM  => self.emit_alu32_imm32(mem, 0x81, 5, dst, insn.imm),
                ebpf::SUB32_REG  => self.emit_alu32(mem, 0x29, src, dst),
                ebpf::MUL32_IMM
                | ebpf::MUL32_REG
                | ebpf::DIV32_IMM
                | ebpf::DIV32_REG
                | ebpf::MOD32_IMM
                | ebpf::MOD32_REG =>
                    self.emit_muldivmod(mem, insn_ptr, insn.opc, src, dst, insn.imm),
                ebpf::OR32_IMM   => self.emit_alu32_imm32(mem, 0x81, 1, dst, insn.imm),
                ebpf::OR32_REG   => self.emit_alu32(mem, 0x09, src, dst),
                ebpf::AND32_IMM  => self.emit_alu32_imm32(mem, 0x81, 4, dst, insn.imm),
                ebpf::AND32_REG  => self.emit_alu32(mem, 0x21, src, dst),
                ebpf::LSH32_IMM  => self.emit_alu32_imm8(mem, 0xc1, 4, dst, insn.imm as i8),
                ebpf::LSH32_REG  => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu32(mem, 0xd3, 4, dst);
                }
                ebpf::RSH32_IMM  => self.emit_alu32_imm8(mem, 0xc1, 5, dst, insn.imm as i8),
                ebpf::RSH32_REG  => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu32(mem, 0xd3, 5, dst);
                }
                ebpf::NEG32      => self.emit_alu32(mem, 0xf7, 3, dst),
                ebpf::XOR32_IMM  => self.emit_alu32_imm32(mem, 0x81, 6, dst, insn.imm),
                ebpf::XOR32_REG  => self.emit_alu32(mem, 0x31, src, dst),
                ebpf::MOV32_IMM  => self.emit_alu32_imm32(mem, 0xc7, 0, dst, insn.imm),
                ebpf::MOV32_REG  => self.emit_alu32(mem, 0x89, src, dst), // 32-bit mov, zero-extends
                ebpf::ARSH32_IMM => self.emit_alu32_imm8(mem, 0xc1, 7, dst, insn.imm as i8),
                ebpf::ARSH32_REG => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu32(mem, 0xd3, 7, dst);
                }
                ebpf::LE         => {
                    // No byte swap on little-endian x86_64, but truncate to the operand size.
                    match insn.imm {
                        // and dst32, 0xffff
                        16 => self.emit_alu32_imm32(mem, 0x81, 4, dst, 0xffff),
                        // mov dst32, dst32 (zero-extends)
                        32 => self.emit_alu32(mem, 0x89, dst, dst),
                        64 => {},
                        _ => Err(JitError::InvalidEndianSize { insn_ptr })?,
                    }
                },
                ebpf::BE         => {
                    match insn.imm {
                        16 => {
                            // rol
                            self.emit1(mem, 0x66); // 16-bit override
                            self.emit_alu32_imm8(mem, 0xc1, 0, dst, 8);
                            // and
                            self.emit_alu32_imm32(mem, 0x81, 4, dst, 0xffff);
                        }
                        32 | 64 => {
                            // bswap
                            let bit = match insn.imm { 64 => 1, _ => 0 };
                            self.emit_basic_rex(mem, bit, 0, dst);
                            self.emit1(mem, 0x0f);
                            self.emit1(mem, 0xc8 | (dst & 0b111));
                        }
                        _ => Err(JitError::InvalidEndianSize { insn_ptr })?,
                    }
                },

                // BPF_ALU64 class
                ebpf::ADD64_IMM  => self.emit_alu64_imm32(mem, 0x81, 0, dst, insn.imm),
                ebpf::ADD64_REG  => self.emit_alu64(mem, 0x01, src, dst),
                ebpf::SUB64_IMM  => self.emit_alu64_imm32(mem, 0x81, 5, dst, insn.imm),
                ebpf::SUB64_REG  => self.emit_alu64(mem, 0x29, src, dst),
                ebpf::MUL64_IMM | ebpf::MUL64_REG |
                    ebpf::DIV64_IMM | ebpf::DIV64_REG |
                    ebpf::MOD64_IMM | ebpf::MOD64_REG =>
                    self.emit_muldivmod(mem, insn_ptr, insn.opc, src, dst, insn.imm),
                ebpf::OR64_IMM   => self.emit_alu64_imm32(mem, 0x81, 1, dst, insn.imm),
                ebpf::OR64_REG   => self.emit_alu64(mem, 0x09, src, dst),
                ebpf::AND64_IMM  => self.emit_alu64_imm32(mem, 0x81, 4, dst, insn.imm),
                ebpf::AND64_REG  => self.emit_alu64(mem, 0x21, src, dst),
                ebpf::LSH64_IMM  => self.emit_alu64_imm8(mem, 0xc1, 4, dst, insn.imm as i8),
                ebpf::LSH64_REG  => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu64(mem, 0xd3, 4, dst);
                },
                ebpf::RSH64_IMM  => self.emit_alu64_imm8(mem, 0xc1, 5, dst, insn.imm as i8),
                ebpf::RSH64_REG  => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu64(mem, 0xd3, 5, dst);
                },
                ebpf::NEG64      => self.emit_alu64(mem, 0xf7, 3, dst),
                ebpf::XOR64_IMM  => self.emit_alu64_imm32(mem, 0x81, 6, dst, insn.imm),
                ebpf::XOR64_REG  => self.emit_alu64(mem, 0x31, src, dst),
                ebpf::MOV64_IMM  => self.emit_load_imm(mem, dst, insn.imm as i64),
                ebpf::MOV64_REG  => self.emit_mov(mem, src, dst),
                ebpf::ARSH64_IMM => self.emit_alu64_imm8(mem, 0xc1, 7, dst, insn.imm as i8),
                ebpf::ARSH64_REG => {
                    self.emit_mov(mem, src, RCX);
                    self.emit_alu64(mem, 0xd3, 7, dst);
                },

                // BPF_JMP class
                ebpf::JA         => self.emit_jmp(mem, target_pc),
                ebpf::JEQ_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x84, target_pc);
                }
                ebpf::JEQ_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x84, target_pc);
                }
                ebpf::JGT_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x87, target_pc);
                }
                ebpf::JGT_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x87, target_pc);
                }
                ebpf::JGE_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x83, target_pc);
                }
                ebpf::JGE_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x83, target_pc);
                }
                ebpf::JLT_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x82, target_pc);
                }
                ebpf::JLT_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x82, target_pc);
                }
                ebpf::JLE_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x86, target_pc);
                }
                ebpf::JLE_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x86, target_pc);
                }
                ebpf::JSET_IMM   => {
                    self.emit_alu64_imm32(mem, 0xf7, 0, dst, insn.imm);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JSET_REG   => {
                    self.emit_alu64(mem, 0x85, src, dst);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JNE_IMM    => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JNE_REG    => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JSGT_IMM   => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8f, target_pc);
                }
                ebpf::JSGT_REG   => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x8f, target_pc);
                }
                ebpf::JSGE_IMM   => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8d, target_pc);
                }
                ebpf::JSGE_REG   => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x8d, target_pc);
                }
                ebpf::JSLT_IMM   => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8c, target_pc);
                }
                ebpf::JSLT_REG   => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x8c, target_pc);
                }
                ebpf::JSLE_IMM   => {
                    self.emit_cmp_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8e, target_pc);
                }
                ebpf::JSLE_REG   => {
                    self.emit_cmp(mem, src, dst);
                    self.emit_jcc(mem, 0x8e, target_pc);
                }

                // BPF_JMP32 class
                ebpf::JEQ_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x84, target_pc);
                }
                ebpf::JEQ_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x84, target_pc);
                }
                ebpf::JGT_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x87, target_pc);
                }
                ebpf::JGT_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x87, target_pc);
                }
                ebpf::JGE_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x83, target_pc);
                }
                ebpf::JGE_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x83, target_pc);
                }
                ebpf::JLT_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x82, target_pc);
                }
                ebpf::JLT_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x82, target_pc);
                }
                ebpf::JLE_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x86, target_pc);
                }
                ebpf::JLE_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x86, target_pc);
                }
                ebpf::JSET_IMM32 => {
                    self.emit_alu32_imm32(mem, 0xf7, 0, dst, insn.imm);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JSET_REG32 => {
                    self.emit_alu32(mem, 0x85, src, dst);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JNE_IMM32  => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JNE_REG32  => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x85, target_pc);
                }
                ebpf::JSGT_IMM32 => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8f, target_pc);
                }
                ebpf::JSGT_REG32 => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x8f, target_pc);
                }
                ebpf::JSGE_IMM32 => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8d, target_pc);
                }
                ebpf::JSGE_REG32 => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x8d, target_pc);
                }
                ebpf::JSLT_IMM32 => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8c, target_pc);
                }
                ebpf::JSLT_REG32 => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x8c, target_pc);
                }
                ebpf::JSLE_IMM32 => {
                    self.emit_cmp32_imm32(mem, dst, insn.imm);
                    self.emit_jcc(mem, 0x8e, target_pc);
                }
                ebpf::JSLE_REG32 => {
                    self.emit_cmp32(mem, src, dst);
                    self.emit_jcc(mem, 0x8e, target_pc);
                }

                ebpf::CALL       => {
                    match insn.src {
                        0x0 => {
                            // For JIT, helpers in use MUST be registered at compile time. The address of
                            // the helper function is embedded in the JIT-compiled program, so helpers
                            // registered or replaced after compiling have no effect on compiled code.
                            if let Some(helper) = helpers.get(&(insn.imm as u32)) {
                                // We reserve RCX for shifts
                                self.emit_mov(mem, R9, RCX);
                                self.emit_call(mem, *helper as usize);
                            } else {
                                Err(JitError::UnknownHelper { id: insn.imm as u32, insn_ptr })?;
                            };
                        }
                        0x1 => {
                            let target_pc = insn_ptr as isize + insn.imm as isize + 1;
                            self.emit_local_call(mem, insn_ptr, target_pc);
                        }
                        _ => {
                            Err(JitError::UnsupportedCallType { src: insn.src, insn_ptr })?;
                        }
                    }
                }
                ebpf::TAIL_CALL  => Err(JitError::TailCallUnsupported { insn_ptr })?,
                ebpf::EXIT       => {
                    self.emit1(mem, 0xc3); // ret
                }

                _                => {
                    Err(JitError::UnknownOpcode { opcode: insn.opc, insn_ptr })?;
                }
            };

            insn_ptr += 1;
        }

        // Epilogue
        self.set_anchor(mem, TARGET_PC_EXIT);
        self.emit_alu32(mem, 0x31, RDX, RDX); // no depth error
        self.set_anchor(mem, TARGET_PC_RESTORE);

        // Move register 0 into rax
        if map_register(0) != RAX {
            self.emit_mov(mem, map_register(0), RAX);
        }

        // Deallocate stack space
        self.emit_alu64_imm32(mem, 0x81, 0, RSP, NATIVE_STACK_ALLOC + FRAME_METADATA_SIZE);

        self.emit_pop(mem, R12);
        self.emit_pop(mem, R15);
        self.emit_pop(mem, R14);
        self.emit_pop(mem, R13);
        self.emit_pop(mem, RBX);
        self.emit_pop(mem, RBP);

        self.emit1(mem, 0xc3); // ret

        // A failed bounds check returns Ok(0).
        self.set_anchor(mem, TARGET_PC_OOB);
        self.emit_alu32(mem, 0x31, RAX, RAX);
        self.emit_alu32(mem, 0x31, R11, R11);

        // Unwind all local calls. R11 holds zero or the failing call's pc + 1.
        self.set_anchor(mem, TARGET_PC_UNWIND);
        self.emit_mov(mem, R11, RDX);
        self.emit_mov(mem, RSP, RCX);
        self.emit_load(mem, OperandSize::S64, RCX, RSP, STACK_BOTTOM_OFFSET);
        self.emit_alu64_imm32(mem, 0x81, 5, RSP, FRAME_METADATA_SIZE); // entry frame metadata
        self.emit_jmp(mem, TARGET_PC_RESTORE);

        Ok(())
    }

    fn resolve_jumps(&mut self, mem: &mut JitMemory) -> Result<(), Error> {
        for jump in &self.jumps {
            let target_loc = match self.special_targets.get(&jump.target_pc) {
                Some(target) => *target,
                None => self.pc_locs[jump.target_pc as usize],
            };

            // Assumes jump offset is at end of instruction
            if !mem.write_enabled {
                continue;
            }
            unsafe {
                let offset_loc = jump.offset_loc as i32 + core::mem::size_of::<i32>() as i32;
                let rel = &(target_loc as i32 - offset_loc) as *const i32;

                let offset_ptr = mem.contents.as_mut_ptr().add(jump.offset_loc);
                ptr::copy_nonoverlapping(rel.cast::<u8>(), offset_ptr, core::mem::size_of::<i32>());
            }
        }
        Ok(())
    }
} // impl JitCompiler

pub struct JitMemory<'a> {
    contents: &'a mut [u8],
    write_enabled: bool,
    /// Length of the anonymous mapping backing `contents`, to unmap on drop. Zero if this
    /// object does not own a mapping (size-counting pass).
    #[cfg(feature = "std")]
    mapped_len: usize,
    offset: usize,
}

impl<'a> JitMemory<'a> {
    fn counter() -> JitMemory<'a> {
        let contents: &'a mut [u8] = unsafe {
            core::slice::from_raw_parts_mut(core::ptr::NonNull::<u8>::dangling().as_ptr(), 0)
        };
        JitMemory {
            contents,
            write_enabled: false,
            #[cfg(feature = "std")]
            mapped_len: 0,
            offset: 0,
        }
    }

    #[cfg(feature = "std")]
    pub fn new(
        prog: &[u8],
        usage: &StackUsage,
        helpers: &HashMap<u32, ebpf::Helper>,
        use_mbuff: bool,
        update_data_ptr: bool,
    ) -> Result<JitMemory<'a>, Error> {
        // Pass 1: size-only, no writes.
        let mut counter = JitMemory::counter();
        let mut jit = JitCompiler::new(usage);
        jit.jit_compile(&mut counter, prog, use_mbuff, update_data_ptr, helpers)?;
        let size = round_up_to_page(counter.offset.max(PAGE_SIZE));

        // Use a dedicated anonymous mapping rather than memory from the global allocator: heap
        // memory may not be made executable (for example, SELinux denies it unless execheap is
        // allowed), and executable pages must not go back to the allocator once freed. The
        // mapping is writable while we emit the code, and executable only afterwards (W^X).
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(JitError::MemoryAllocation(std::io::Error::last_os_error()).into());
        }
        let contents: &'a mut [u8] = unsafe { std::slice::from_raw_parts_mut(ptr.cast(), size) };

        // From here, dropping mem (including on error) unmaps the region.
        let mut mem = JitMemory {
            contents,
            write_enabled: true,
            mapped_len: size,
            offset: 0,
        };

        // Pass 2: real emission + reloc resolution.
        let mut jit = JitCompiler::new(usage);
        jit.jit_compile(&mut mem, prog, use_mbuff, update_data_ptr, helpers)?;
        jit.resolve_jumps(&mut mem)?;

        // Make the code executable, and no longer writable.
        let rc = unsafe { libc::mprotect(ptr, size, libc::PROT_READ | libc::PROT_EXEC) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(JitError::MemoryProtection(err).into());
        }
        mem.write_enabled = false;

        Ok(mem)
    }

    #[cfg(not(feature = "std"))]
    pub fn new(
        prog: &[u8],
        executable_memory: &'a mut [u8],
        usage: &StackUsage,
        helpers: &HashMap<u32, ebpf::Helper>,
        use_mbuff: bool,
        update_data_ptr: bool,
    ) -> Result<JitMemory<'a>, Error> {
        // Pass 1: compute required size.
        let mut counter = JitMemory::counter();
        let mut jit = JitCompiler::new(usage);
        jit.jit_compile(&mut counter, prog, use_mbuff, update_data_ptr, helpers)?;
        let size = round_up_to_page(counter.offset.max(PAGE_SIZE));

        let contents = executable_memory;
        if contents.len() < size {
            return Err(JitError::ExecMemoryTooSmall {
                len: contents.len(),
                required: size,
            }
            .into());
        }
        if contents.as_ptr() as usize % PAGE_SIZE != 0 {
            return Err(JitError::ExecMemoryNotAligned.into());
        }

        let mut mem = JitMemory {
            contents,
            write_enabled: true,
            offset: 0,
        };

        // Pass 2: real emission + reloc resolution.
        let mut jit = JitCompiler::new(usage);
        jit.jit_compile(&mut mem, prog, use_mbuff, update_data_ptr, helpers)?;
        jit.resolve_jumps(&mut mem)?;

        Ok(mem)
    }

    pub fn get_prog(&self) -> MachineCode {
        unsafe { mem::transmute(self.contents.as_ptr()) }
    }
}

impl Index<usize> for JitMemory<'_> {
    type Output = u8;

    fn index(&self, _index: usize) -> &u8 {
        &self.contents[_index]
    }
}

impl IndexMut<usize> for JitMemory<'_> {
    fn index_mut(&mut self, _index: usize) -> &mut u8 {
        &mut self.contents[_index]
    }
}

#[cfg(feature = "std")]
impl Drop for JitMemory<'_> {
    fn drop(&mut self) {
        if self.mapped_len > 0 {
            // Nothing sensible to do if this fails; the region is leaked at worst.
            unsafe { libc::munmap(self.contents.as_mut_ptr().cast(), self.mapped_len) };
        }
    }
}

impl core::fmt::Debug for JitMemory<'_> {
    fn fmt(&self, fmt: &mut Formatter) -> Result<(), FormatterError> {
        fmt.write_str("JIT contents: [")?;
        fmt.write_str(" ] | ")?;
        fmt.debug_struct("JIT memory")
            .field("offset", &self.offset)
            .finish()
    }
}
