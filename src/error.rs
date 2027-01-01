// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! Error types returned by rbpf.
//!
//! All fallible operations on the virtual machines return an [`Error`](enum@Error). Errors coming
//! from a specific component (verifier, interpreter, JIT compiler, Cranelift backend) are wrapped
//! into a dedicated variant holding a more specific error type, so that callers can match on the
//! precise reason for the failure.
//!
//! The assembler, independent from the virtual machines, returns an [`AssemblerError`].

use crate::lib::*;
use core::fmt;
use thiserror::Error;

/// Boxed error, used to carry errors returned by user-provided callbacks.
pub type BoxedError = Box<dyn core::error::Error + Send + Sync + 'static>;

/// Error returned by rbpf.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The program was rejected by the verifier.
    #[error("[Verifier] Error: {0}")]
    Verifier(#[from] VerifierError),

    /// The interpreter failed to run the program. The x86-64 JIT also returns
    /// this variant for [`InterpreterError::CallDepthExceeded`].
    #[error("Error: {0}")]
    Interpreter(#[from] InterpreterError),

    /// The JIT compiler failed to compile the program.
    #[error("[JIT] Error: {0}")]
    Jit(#[from] JitError),

    /// The Cranelift backend failed to compile the program.
    #[cfg(feature = "cranelift")]
    #[error("[CRANELIFT] Error: {0}")]
    Cranelift(#[from] CraneliftError),

    /// The assembler failed to translate the program.
    #[error(transparent)]
    Assembler(#[from] AssemblerError),

    /// No program has been loaded into the VM.
    #[error("Error: No program set, call prog_set() to load one")]
    NoProgram,

    /// No executable memory was provided for the JIT compiler (no_std only).
    #[error("Error: No custom executable memory set, call set_jit_exec_memory() to set one")]
    NoExecMemory,

    /// The program has not been JIT-compiled.
    #[error("Error: program has not been JIT-compiled")]
    NotJitCompiled,

    /// The program has not been compiled with Cranelift.
    #[error("Error: program has not been compiled with cranelift")]
    NotCraneliftCompiled,

    /// The offsets for the metadata buffer are too large.
    #[error("Error: data_offset or data_end_offset too large")]
    MbuffOffsetsTooLarge,

    /// The metadata buffer is too small for the offsets of the packet data pointers.
    #[error(
        "Error: buffer too small ({len:?}), cannot use data_offset {data_offset:?} and data_end_offset {data_end_offset:?}"
    )]
    MbuffTooSmall {
        /// Length of the metadata buffer.
        len: usize,
        /// Offset of the pointer to the start of packet data.
        data_offset: usize,
        /// Offset of the pointer to the end of packet data.
        data_end_offset: usize,
    },
}

/// Error returned by the assembler.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum AssemblerError {
    /// The source code could not be parsed.
    #[error(
        "{}{message}",
        .position.map(|pos| format!("Parse error at {pos}\n")).unwrap_or_default()
    )]
    Parse {
        /// Position of the error in the source code. Only available when rbpf is built with the
        /// `std` feature.
        position: Option<SourcePosition>,
        /// Description of the error: unexpected token and expected tokens.
        message: String,
    },

    /// Unknown instruction mnemonic.
    #[error("Invalid instruction {0:?}")]
    InvalidInstruction(String),

    /// The operands of an instruction could not be encoded.
    #[error("Failed to encode {name}: {source}")]
    Encode {
        /// Mnemonic of the instruction.
        name: String,
        /// Reason for the failure.
        #[source]
        source: EncodeError,
    },
}

/// Position in the source code passed to the assembler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourcePosition {
    /// Line number, starting at 1.
    pub line: u32,
    /// Column number, starting at 1.
    pub column: u32,
}

impl fmt::Display for SourcePosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line: {}, column: {}", self.line, self.column)
    }
}

/// Error returned by the assembler when encoding an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum EncodeError {
    /// Invalid destination register.
    #[error("Invalid destination register {0}")]
    InvalidDstRegister(i64),

    /// Invalid source register.
    #[error("Invalid source register {0}")]
    InvalidSrcRegister(i64),

    /// Offset not fitting in 16 bits.
    #[error("Invalid offset {0}")]
    InvalidOffset(i64),

    /// Immediate not fitting in 32 bits.
    #[error("Invalid immediate {0}")]
    InvalidImmediate(i64),

    /// More than three operands.
    #[error("Too many operands")]
    TooManyOperands,

    /// Operands not matching the instruction.
    #[error("Unexpected operands: {0:?}")]
    UnexpectedOperands(Vec<crate::assembler::Operand>),
}

/// Error returned by a verifier, when rejecting a program.
///
/// Custom verifiers (see [`Verifier`](crate::Verifier)) can reuse the variants describing checks
/// they share with the default verifier, or return their own errors with [`VerifierError::custom`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifierError {
    /// The program length is not a multiple of the instruction size.
    #[error("eBPF program length must be a multiple of {insn_size:?} octets, here {len:?}")]
    InvalidProgLen {
        /// Size of an eBPF instruction, in bytes.
        insn_size: usize,
        /// Length of the program, in bytes.
        len: usize,
    },

    /// The program contains too many instructions.
    #[error("eBPF program length limited to {max:?}, here {len:?}")]
    ProgTooLong {
        /// Maximum number of instructions.
        max: usize,
        /// Number of instructions in the program.
        len: usize,
    },

    /// The program is empty.
    #[error("no program set, call set_program() to load one")]
    EmptyProg,

    /// The last instruction of the program may fall through.
    #[error("program does not end with EXIT or JA instruction")]
    MissingExit,

    /// Byte swap instruction with an invalid size.
    #[error("unsupported argument for LE/BE (insn #{insn_ptr:?})")]
    InvalidEndianSize {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Legacy packet load using reserved fields.
    #[error("BPF_LD_[ABS|IND] uses reserved fields (insn #{insn_ptr:?})")]
    LdAbsIndReservedFields {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// LD_DW_IMM instruction with an invalid second slot.
    #[error("incomplete LD_DW instruction (insn #{insn_ptr:?})")]
    IncompleteLdDw {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Jump to the instruction itself.
    #[error("infinite loop (insn #{insn_ptr:?})")]
    InfiniteLoop {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Jump to a target outside of the program.
    #[error("jump out of code to #{target:?} (insn #{insn_ptr:?})")]
    JumpOutOfCode {
        /// Index of the jump target.
        target: isize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Jump to the second slot of a LD_DW_IMM instruction.
    #[error("jump to middle of LD_DW at #{target:?} (insn #{insn_ptr:?})")]
    JumpToMiddleOfLdDw {
        /// Index of the jump target.
        target: isize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// ALU instruction with a non-zero offset field.
    #[error("ALU instruction uses reserved offset field (insn #{insn_ptr:?})")]
    AluReservedOffset {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Invalid source register.
    #[error("invalid source register (insn #{insn_ptr:?})")]
    InvalidSrcRegister {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Write to the read-only frame pointer r10.
    #[error("cannot write into register r10 (insn #{insn_ptr:?})")]
    WriteToR10 {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Invalid destination register.
    #[error("invalid destination register (insn #{insn_ptr:?})")]
    InvalidDstRegister {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Atomic instruction other than legacy XADD.
    #[error("atomic operations other than legacy XADD are not supported (insn #{insn_ptr:?})")]
    UnsupportedAtomic {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Atomic operation on the stack, at an offset from r10 that is not naturally aligned.
    #[error(
        "misaligned atomic operation on the stack: offset {off} from r10, required alignment {alignment} (insn #{insn_ptr:?})"
    )]
    UnalignedStackAtomic {
        /// Index of the faulty instruction.
        insn_ptr: usize,
        /// Offset from r10.
        off: i16,
        /// Required alignment, in bytes.
        alignment: usize,
    },

    /// Instruction using reserved fields.
    #[error("{insn_name} uses reserved fields (insn #{insn_ptr:?})")]
    ReservedFields {
        /// Name of the instruction, or of its class (for example, "JA" or "ALU64").
        insn_name: &'static str,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// eBPF-to-eBPF call to a target outside of the program.
    #[error("call out of code to #{target:?} (insn #{insn_ptr:?})")]
    CallOutOfCode {
        /// Index of the call target.
        target: isize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// eBPF-to-eBPF call to the second slot of a LD_DW_IMM instruction.
    #[error("call to middle of LD_DW at #{target:?} (insn #{insn_ptr:?})")]
    CallToMiddleOfLdDw {
        /// Index of the call target.
        target: isize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unsupported call type (source register value of a CALL instruction).
    #[error("unsupported call type #{src:?} (insn #{insn_ptr:?})")]
    UnsupportedCallType {
        /// Source register value of the instruction.
        src: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Tail calls are not supported.
    #[error("TAIL_CALL is not supported (insn #{insn_ptr:?})")]
    TailCallUnsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unknown opcode.
    #[error("unknown eBPF opcode {opcode:#x} (insn #{insn_ptr:?})")]
    UnknownOpcode {
        /// Opcode of the instruction.
        opcode: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Execution can jump out of the program.
    #[error("jumped out of code to #{insn_ptr:?}")]
    JumpedOutOfCode {
        /// Index of the instruction past the end of the program.
        insn_ptr: usize,
    },

    /// Error returned by a custom verifier.
    #[error(transparent)]
    Custom(BoxedError),
}

impl VerifierError {
    /// Create a custom verifier error, from an error type or from a message.
    ///
    /// # Examples
    ///
    /// ```
    /// use rbpf::VerifierError;
    ///
    /// let err = VerifierError::custom("program uses forbidden helper");
    /// assert_eq!(err.to_string(), "program uses forbidden helper");
    /// ```
    pub fn custom<E: Into<BoxedError>>(error: E) -> Self {
        VerifierError::Custom(error.into())
    }
}

/// Type of memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    /// Memory load.
    Load,
    /// Memory store.
    Store,
}

impl fmt::Display for AccessType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccessType::Load => f.write_str("load"),
            AccessType::Store => f.write_str("store"),
        }
    }
}

/// Address and length of a memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    /// Start address of the region.
    pub start: u64,
    /// Length of the region, in bytes.
    pub len: u64,
}

impl fmt::Display for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}/{:#x}", self.start, self.len)
    }
}

/// Error returned by the interpreter when running a program.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InterpreterError {
    /// Memory access outside of the memory regions accessible to the program.
    #[error(
        "out of bounds memory {access_type} (insn #{insn_ptr:?}), addr {addr:#x}, size {len:?}\nmbuff: {mbuff}, mem: {mem}, stack: {stack}"
    )]
    OutOfBoundsAccess {
        /// Type of the access.
        access_type: AccessType,
        /// Index of the faulty instruction.
        insn_ptr: usize,
        /// Address of the access.
        addr: u64,
        /// Size of the access, in bytes.
        len: usize,
        /// Metadata buffer region.
        mbuff: MemoryRegion,
        /// Packet data region.
        mem: MemoryRegion,
        /// Stack region.
        stack: MemoryRegion,
    },

    /// Unaligned atomic operation.
    #[error(
        "unaligned atomic XADD ({insn_name}) (insn #{insn_ptr}), addr {addr:#x}, required alignment {alignment}"
    )]
    UnalignedAtomic {
        /// Name of the instruction (ST_W_XADD or ST_DW_XADD).
        insn_name: &'static str,
        /// Index of the faulty instruction.
        insn_ptr: usize,
        /// Address of the access.
        addr: u64,
        /// Required alignment, in bytes.
        alignment: usize,
    },

    /// 64-bit atomic operations are not available on the target.
    #[error("atomic XADD (ST_DW_XADD) requires 64-bit atomics on this target (insn #{insn_ptr})")]
    Atomic64Unsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Call to a helper function that has not been registered.
    #[error("unknown helper function (id: {id:#x}) (insn #{insn_ptr})")]
    UnknownHelper {
        /// Identifier of the helper function.
        id: u32,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Too many nested eBPF-to-eBPF calls.
    #[error("too many nested calls (max: {max}) (insn #{insn_ptr})")]
    CallDepthExceeded {
        /// Maximum call depth.
        max: usize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unsupported call type (source register value of a CALL instruction).
    #[error("unsupported call type #{src} (insn #{insn_ptr})")]
    UnsupportedCallType {
        /// Source register value of the instruction.
        src: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Tail calls are not supported.
    #[error("TAIL_CALL is not supported (insn #{insn_ptr})")]
    TailCallUnsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unknown opcode.
    #[error("unknown eBPF opcode {opcode:#x} (insn #{insn_ptr})")]
    UnknownOpcode {
        /// Opcode of the instruction.
        opcode: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// The program ran past its last instruction.
    #[error("program fell off the end without reaching an EXIT instruction")]
    FellOffEnd,
}

/// Error returned by the JIT compiler.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JitError {
    /// Byte swap instruction with an invalid size.
    #[error("unsupported argument for LE/BE (insn #{insn_ptr:?})")]
    InvalidEndianSize {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Call to a helper function that has not been registered.
    #[error("unknown helper function (id: {id:#x}) (insn #{insn_ptr:?})")]
    UnknownHelper {
        /// Identifier of the helper function.
        id: u32,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unsupported call type (source register value of a CALL instruction).
    #[error("unexpected call type #{src:?} (insn #{insn_ptr:?})")]
    UnsupportedCallType {
        /// Source register value of the instruction.
        src: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Tail calls are not supported.
    #[error("TAIL_CALL is not supported (insn #{insn_ptr:?})")]
    TailCallUnsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unknown opcode.
    #[error("unknown eBPF opcode {opcode:#x} (insn #{insn_ptr:?})")]
    UnknownOpcode {
        /// Opcode of the instruction.
        opcode: u8,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Failed to allocate memory for the JIT-compiled program.
    #[cfg(feature = "std")]
    #[error("failed to allocate JIT memory: {0}")]
    MemoryAllocation(#[source] std::io::Error),

    /// Failed to make the memory holding the JIT-compiled program executable.
    #[cfg(feature = "std")]
    #[error("failed to make JIT memory executable: {0}")]
    MemoryProtection(#[source] std::io::Error),

    /// The executable memory provided is too small for the JIT-compiled program.
    #[error("executable memory is too small ({len:?} bytes, {required:?} required)")]
    ExecMemoryTooSmall {
        /// Size of the memory provided.
        len: usize,
        /// Size required for the program.
        required: usize,
    },

    /// The executable memory provided is not aligned on a page boundary.
    #[error("executable memory is not aligned on a page boundary")]
    ExecMemoryNotAligned,
}

/// Error returned by the Cranelift backend.
#[cfg(feature = "cranelift")]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CraneliftError {
    /// The host machine is not supported by Cranelift.
    #[error("host machine is not supported: {0}")]
    UnsupportedHost(&'static str),

    /// Failed to define the function.
    #[error("cannot define function: {0}")]
    DefineFunction(#[source] Box<cranelift_module::ModuleError>),

    /// Failed to finalize the definitions.
    #[error("cannot finalize definitions: {0}")]
    FinalizeDefinitions(#[source] Box<cranelift_module::ModuleError>),

    /// Byte swap instruction with an invalid size.
    #[error("unsupported argument for LE/BE (insn #{insn_ptr})")]
    InvalidEndianSize {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// eBPF-to-eBPF calls are not supported.
    #[error("eBPF-to-eBPF calls are not supported by the Cranelift backend (insn #{insn_ptr})")]
    LocalCallUnsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Call to a helper function that has not been registered.
    #[error("unknown helper function (id: {id:#x}) (insn #{insn_ptr})")]
    UnknownHelper {
        /// Identifier of the helper function.
        id: u32,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Tail calls are not supported.
    #[error("TAIL_CALL is not supported (insn #{insn_ptr})")]
    TailCallUnsupported {
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Unsupported instruction.
    #[error("unsupported instruction {insn:?} (insn #{insn_ptr})")]
    UnsupportedInstruction {
        /// The instruction.
        insn: crate::ebpf::Insn,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },

    /// Jump to a target outside of the program.
    #[error("jump out of code to #{target} (insn #{insn_ptr})")]
    JumpOutOfCode {
        /// Index of the jump target.
        target: isize,
        /// Index of the faulty instruction.
        insn_ptr: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let cases: Vec<(Error, &str)> = vec![
            (
                VerifierError::JumpOutOfCode {
                    target: 3,
                    insn_ptr: 0,
                }
                .into(),
                "[Verifier] Error: jump out of code to #3 (insn #0)",
            ),
            (
                VerifierError::UnknownOpcode {
                    opcode: 0x06,
                    insn_ptr: 0,
                }
                .into(),
                "[Verifier] Error: unknown eBPF opcode 0x6 (insn #0)",
            ),
            (
                VerifierError::custom("custom verifier rejection").into(),
                "[Verifier] Error: custom verifier rejection",
            ),
            (
                InterpreterError::OutOfBoundsAccess {
                    access_type: AccessType::Store,
                    insn_ptr: 1,
                    addr: 0x1000,
                    len: 8,
                    mbuff: MemoryRegion { start: 0, len: 0 },
                    mem: MemoryRegion {
                        start: 0x2000,
                        len: 0x10,
                    },
                    stack: MemoryRegion {
                        start: 0x3000,
                        len: 0x200,
                    },
                }
                .into(),
                "Error: out of bounds memory store (insn #1), addr 0x1000, size 8\n\
                 mbuff: 0x0/0x0, mem: 0x2000/0x10, stack: 0x3000/0x200",
            ),
            (
                InterpreterError::UnknownHelper {
                    id: 0x3f,
                    insn_ptr: 2,
                }
                .into(),
                "Error: unknown helper function (id: 0x3f) (insn #2)",
            ),
            (
                JitError::UnsupportedCallType {
                    src: 2,
                    insn_ptr: 0,
                }
                .into(),
                "[JIT] Error: unexpected call type #2 (insn #0)",
            ),
            (
                AssemblerError::Encode {
                    name: "add".to_string(),
                    source: EncodeError::InvalidDstRegister(16),
                }
                .into(),
                "Failed to encode add: Invalid destination register 16",
            ),
            (
                AssemblerError::Parse {
                    position: Some(SourcePosition { line: 1, column: 6 }),
                    message: "Unexpected end of input\nExpected digit".to_string(),
                }
                .into(),
                "Parse error at line: 1, column: 6\nUnexpected end of input\nExpected digit",
            ),
            (
                AssemblerError::Parse {
                    position: None,
                    message: "unexpected parse".to_string(),
                }
                .into(),
                "unexpected parse",
            ),
            (
                AssemblerError::Encode {
                    name: "add".to_string(),
                    source: EncodeError::UnexpectedOperands(vec![
                        crate::assembler::Operand::Integer(1),
                        crate::assembler::Operand::Register(2),
                    ]),
                }
                .into(),
                "Failed to encode add: Unexpected operands: [Integer(1), Register(2)]",
            ),
            (
                Error::NoProgram,
                "Error: No program set, call prog_set() to load one",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(err.to_string(), expected);
        }
    }

    #[test]
    fn test_error_is_send_sync() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<Error>();
    }
}
