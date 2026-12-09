# zinx / monaddb

Pure-Zig rewrite of MonadDB (Monad's asynchronous direct-I/O TrieDB storage engine) built strictly under [docs/TIGERSTYLE.md](../../docs/TIGERSTYLE.md) and [AGENTS.md](../../AGENTS.md).

## Reference

- Upstream C++ specification: `/mnt/disk0/repos/monad` (`5e5ca3727`)
  - `category/async` — `io_uring` + `O_DIRECT` chunked storage pool, aligned page buffers, async read/write pipelines
  - `category/mpt` — versioned on-disk Merkle Patricia Trie, node layout, metadata superblock ring, node cache, and compaction
- Architecture reference for Zig static memory, `io_uring` direct-I/O boundaries, superblock durability, and deterministic storage-fault simulation: [TigerBeetle](https://github.com/tigerbeetle/tigerbeetle)

## Build order (verification first)

1. Verification framework (in-memory deterministic storage fault simulator, torn-write / crash-recovery oracle, differential MPT state-root oracle, and fuzz harnesses).
2. `async` storage pool and `io_uring` `O_DIRECT` I/O engine.
3. `mpt` node layout, nibbles, Keccak/RLP state-root computation, iterative traversal, batched updates, metadata ring, and compaction.
