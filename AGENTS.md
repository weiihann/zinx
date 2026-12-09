# AGENTS.md

This repository rewrites Monad's RaptorCast protocol in Zig.

## Style and engineering standard

Every design decision, source file, test, and script in this repository must strictly follow [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md). Read [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md) in full before designing or writing code.

Core non-negotiable constraints from TigerStyle:

- **Static memory.** Allocate all memory upfront at initialization. Perform zero dynamic allocations or frees after initialization.
- **Bounded execution.** Put an explicit upper bound on every loop, queue, table, and buffer. Do not use recursion.
- **Explicit types.** Use explicitly-sized integers (`u8`, `u16`, `u32`, `u64`) instead of architecture-dependent `usize` in data structures and protocol logic.
- **High assertion density.** Average at least two assertions per function. Assert preconditions, postconditions, invariants, positive space, and negative space. Pair assertions across boundaries. Split compound assertions into separate statements. Use `comptime` assertions for constants, layouts, and bounds.
- **Size limits and formatting.** Enforce a hard 70-line limit per function and a hard 100-column line limit. Use 4-space indentation and `zig fmt`.
- **Naming.** Use `snake_case` for file, function, and variable names. Put units and qualifiers last in descending order of significance (for example, `chunk_bytes_max`). Pass arguments over 16 bytes as `*const` and initialize large structs in place with an out pointer.
- **Explicit errors and options.** Handle every error explicitly. Pass options structs explicitly at call sites instead of relying on implicit defaults.
- **Minimal dependencies and tooling.** Keep runtime dependencies to zero outside the Zig toolchain unless explicitly approved. Write repository tooling and verification checks in Zig rather than shell scripts where practical.

## Reference and verification

Monad's Rust crates (`monad-raptor` and `monad-raptorcast`) define the wire protocol and behavioral reference. Use them as a specification and differential oracle for wire compatibility and state-machine behavior, not as a template for allocation patterns or abstractions.

For Zig architecture, module layout, static memory patterns, IO boundaries, fuzzing, and deterministic simulation design, refer to the [TigerBeetle codebase](https://github.com/tigerbeetle/tigerbeetle).

Verification comes first. Every protocol component must be proven against deterministic tests, differential checks, fuzzing, and deterministic simulation before it is considered complete.
