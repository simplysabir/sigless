use pinocchio::{no_allocator, nostd_panic_handler, program_entrypoint};

use crate::process_instruction;

program_entrypoint!(process_instruction);
// The program never allocates. Any attempt to allocate fails instead of
// silently using heap memory.
no_allocator!();
nostd_panic_handler!();
