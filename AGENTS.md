# AGENTS.md

`zinx` is a pure-Zig monorepo rewriting Monad's core infrastructure subsystems under [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md):

- `common/` — shared zero-dependency TigerStyle foundations (`stdx`, `rlp`, deterministic `testing`).
- `raptorcast/` — Monad's networking stack (`monad-raptor`, `monad-merkle`, `monad-wireauth`, `monad-leanudp`, `monad-peer-discovery`, `monad-raptorcast`, and `monad-dataplane`).
- `monaddb/` — Monad's asynchronous direct-I/O TrieDB storage engine (`category/async` and `category/mpt`).

## Style and engineering standard

Every design decision, source file, test, and script in this repository must strictly follow [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md). Read [docs/TIGERSTYLE.md](docs/TIGERSTYLE.md) in full before designing or writing code.

Core non-negotiable constraints from TigerStyle:

- **Static memory.** Allocate all memory upfront at initialization (packet buffers, page caches, `io_uring` submission/completion queues, traversal stacks, compaction arenas). Perform zero dynamic allocations or frees after initialization.
- **Bounded execution.** Put an explicit upper bound on every loop, queue, table, trie depth, compaction batch, and buffer. Do not use recursion (implement trie traversal, update, and Merkle computation iteratively with explicit fixed-capacity stacks).
- **Explicit types.** Use explicitly-sized integers (`u8`, `u16`, `u32`, `u64`) and explicit packed/extern wire and on-disk layouts instead of architecture-dependent `usize` in data structures, protocol logic, and storage formats.
- **High assertion density.** Average at least two assertions per function. Assert preconditions, postconditions, invariants, alignment (`O_DIRECT` sector/page boundaries), positive space, and negative space. Pair assertions across network and disk I/O boundaries. Split compound assertions into separate statements. Use `comptime` assertions for constants, layouts, sizes, and bounds.
- **Size limits and formatting.** Enforce a hard 70-line limit per function and a hard 100-column line limit. Use 4-space indentation and `zig fmt`.
- **Naming.** Use `snake_case` for file, function, and variable names. Put units and qualifiers last in descending order of significance (for example, `chunk_bytes_max`, `page_offset_bytes`). Pass arguments over 16 bytes as `*const` and initialize large structs in place with an out pointer.
- **Explicit errors and options.** Handle every error explicitly, including partial I/O, `EAGAIN`, checksum mismatches, torn writes, and corrupted headers. Pass options structs explicitly at call sites instead of relying on implicit defaults.
- **Minimal dependencies and tooling.** Keep runtime dependencies to zero outside the Zig toolchain unless explicitly approved. Write repository tooling and verification checks in Zig rather than shell scripts where practical.

## Reference and verification

- **RaptorCast (`raptorcast/`):** Monad's Rust crates in `/mnt/disk0/repos/monad-bft` (`monad-raptor`, `monad-merkle`, `monad-wireauth`, `monad-leanudp`, `monad-peer-discovery`, `monad-raptorcast`, `monad-dataplane`) define the wire protocol and behavioral reference.
- **MonadDB (`monaddb/`):** Monad's C++ implementation in `/mnt/disk0/repos/monad` (`category/async` and `category/mpt`) defines the on-disk layout, versioned Merkle Patricia Trie semantics, and behavioral reference.

Use both upstream repositories strictly as specifications and differential oracles for compatibility and invariants, not as templates for allocation patterns, C++ fiber/sender abstractions, or exception handling.

For Zig architecture, module layout, static memory patterns, Linux `io_uring` direct-I/O boundaries, superblock/metadata durability, fuzzing, and deterministic simulation (network and crash/storage-fault injection), refer to the [TigerBeetle codebase](https://github.com/tigerbeetle/tigerbeetle).

Verification comes first. Every protocol and storage component must be proven against deterministic unit tests, differential oracle checks, fuzzing, and deterministic simulation before it is considered complete.
