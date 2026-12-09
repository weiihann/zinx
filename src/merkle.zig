const std = @import("std");
const stdx = @import("stdx");
pub const blake3 = @import("merkle/blake3.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

/// 20-byte truncated BLAKE3 hash matching `monad-merkle::MerkleHash` (MATCH-002).
pub const Hash20 = [20]u8;
pub const depth_min: u8 = 1;
pub const depth_max: u8 = 15;
pub const leaves_max: u16 = 16_384;
pub const nodes_max: u16 = 32_767;
pub const siblings_max: u8 = depth_max - 1;

comptime {
    comptime_assert(leaves_max == (@as(u16, 1) << (depth_max - 1)));
    comptime_assert(nodes_max == (leaves_max * 2) - 1);
    comptime_assert(siblings_max == 14);
}

/// Precomputed hashes of complete all-zero subtrees at height `h` (`h = 0` is `[0; 20]`).
const zero_subtree_hashes: [depth_max]Hash20 = blk: {
    @setEvalBranchQuota(200_000);
    var table: [depth_max]Hash20 = undefined;
    table[0] = [_]u8{0} ** 20;
    var h: usize = 1;
    while (h < depth_max) : (h += 1) {
        table[h] = blake3.hash_pair_fast(&table[h - 1], &table[h - 1]);
    }
    break :blk table;
};

pub fn hash_leaf(data: []const u8) Hash20 {
    const result = blake3.hash_leaf_fast(data);
    assert(result.len == 20);
    assert(data.len <= std.math.maxInt(usize));
    return result;
}

pub fn hash_pair(left: *const Hash20, right: *const Hash20) Hash20 {
    assert(left.len == 20);
    assert(right.len == 20);
    return blake3.hash_pair_fast(left, right);
}

pub fn hash_leaves_strided(
    base_ptr: [*]const u8,
    stride: usize,
    leaf_len: usize,
    count: usize,
    out_hashes: []Hash20,
) void {
    assert(out_hashes.len >= count);
    assert(stride >= leaf_len);
    blake3.hash_leaves_strided(base_ptr, stride, leaf_len, count, out_hashes);
}

/// Computes the 20-byte Merkle root from a leaf hash, 0-based leaf index,
/// and top-to-bottom sibling proof slice (`monad-merkle::MerkleProof::compute_root`).
pub fn compute_root(
    leaf_hash: *const Hash20,
    leaf_idx: u16,
    siblings: []const Hash20,
) ?Hash20 {
    if (siblings.len >= depth_max) return null;

    const shift: u4 = @intCast(siblings.len);
    const num_leaves: u16 = @as(u16, 1) << shift;
    if (leaf_idx >= num_leaves) return null;

    const tree_len: u16 = (num_leaves * 2) - 1;
    const leaf_start: u16 = tree_len - num_leaves;
    var current_idx: u16 = leaf_start + leaf_idx;
    var current_hash: Hash20 = leaf_hash.*;

    var step: u8 = @intCast(siblings.len);
    while (step > 0) {
        step -= 1;
        const sibling = &siblings[step];
        assert(current_idx > 0);
        if (current_idx % 2 == 1) {
            current_hash = blake3.hash_pair_fast(&current_hash, sibling);
        } else {
            current_hash = blake3.hash_pair_fast(sibling, &current_hash);
        }
        current_idx = (current_idx - 1) / 2;
    }

    assert(current_idx == 0);
    return current_hash;
}

/// Static single-root verified Merkle interior-node cache (zero heap allocations).
/// Only stores nodes proven to hash to `cached_root`; verifies every sibling byte.
pub const VerifiedMerkleCache = struct {
    pub const node_cap: u16 = 2048;
    const bitset_words: usize = node_cap / 64;

    cached_root: Hash20 = [_]u8{0} ** 20,
    cached_depth: u8 = 0,
    has_root: bool = false,
    valid_bits: [bitset_words]u64 = [_]u64{0} ** bitset_words,
    nodes: [node_cap]Hash20 = undefined,

    comptime {
        comptime_assert(node_cap == 2048);
        comptime_assert(bitset_words == 32);
    }

    pub fn reset(self: *VerifiedMerkleCache, root_hash: *const Hash20, depth: u8) void {
        assert(depth >= depth_min and depth <= depth_max);
        assert(self.valid_bits.len == bitset_words);
        self.cached_root = root_hash.*;
        self.cached_depth = depth;
        self.has_root = true;
        @memset(&self.valid_bits, 0);
        self.set_node(0, root_hash);
    }

    pub fn load_tree(self: *VerifiedMerkleCache, tree: *const MerkleTree) void {
        assert(tree.depth >= depth_min);
        assert(tree.tree_len > 0);
        if (tree.tree_len > node_cap) return;
        const r = tree.root();
        self.cached_root = r;
        self.cached_depth = tree.depth;
        self.has_root = true;
        @memset(&self.valid_bits, 0);
        @memcpy(self.nodes[0..tree.tree_len], tree.nodes[0..tree.tree_len]);
        var idx: u16 = 0;
        while (idx < tree.tree_len) : (idx += 1) {
            self.valid_bits[idx >> 6] |= (@as(u64, 1) << @intCast(idx & 63));
        }
    }

    inline fn is_valid(self: *const VerifiedMerkleCache, idx: u16) bool {
        if (idx >= node_cap) return false;
        return (self.valid_bits[idx >> 6] & (@as(u64, 1) << @intCast(idx & 63))) != 0;
    }

    inline fn set_node(self: *VerifiedMerkleCache, idx: u16, hash: *const Hash20) void {
        if (idx >= node_cap) return;
        self.nodes[idx] = hash.*;
        self.valid_bits[idx >> 6] |= (@as(u64, 1) << @intCast(idx & 63));
    }

    /// Cryptographically exact verification of `(leaf_hash, leaf_idx, siblings)` against
    /// `expected_root`, reusing verified interior nodes and verifying every sibling byte.
    pub fn verify_proof(
        self: *VerifiedMerkleCache,
        leaf_hash: *const Hash20,
        leaf_idx: u16,
        siblings: []const Hash20,
        expected_root: *const Hash20,
    ) bool {
        if (siblings.len >= depth_max) return false;
        const depth: u8 = @intCast(siblings.len + 1);
        const num_leaves: u16 = @as(u16, 1) << @intCast(siblings.len);
        if (leaf_idx >= num_leaves) return false;

        const tree_len: u16 = (num_leaves * 2) - 1;
        if (tree_len > node_cap) {
            const root = compute_root(leaf_hash, leaf_idx, siblings) orelse return false;
            return std.mem.eql(u8, &root, expected_root);
        }

        const root_matches = self.has_root and self.cached_depth == depth and
            std.mem.eql(u8, &self.cached_root, expected_root);
        if (!root_matches) {
            return self.verify_and_seed(leaf_hash, leaf_idx, siblings, expected_root, depth);
        }
        return self.verify_with_cache(leaf_hash, leaf_idx, siblings, expected_root, num_leaves);
    }

    fn verify_and_seed(
        self: *VerifiedMerkleCache,
        leaf_hash: *const Hash20,
        leaf_idx: u16,
        siblings: []const Hash20,
        expected_root: *const Hash20,
        depth: u8,
    ) bool {
        assert(depth >= depth_min and depth <= depth_max);
        assert(siblings.len == depth - 1);
        const num_leaves: u16 = @as(u16, 1) << @intCast(siblings.len);
        const leaf_start: u16 = num_leaves - 1;

        var path_idx: [depth_max]u16 = undefined;
        var path_hash: [depth_max]Hash20 = undefined;
        var sib_idx_arr: [siblings_max]u16 = undefined;

        var cur_idx: u16 = leaf_start + leaf_idx;
        var cur_hash: Hash20 = leaf_hash.*;
        var path_len: u8 = 0;

        var step: u8 = @intCast(siblings.len);
        while (step > 0) {
            step -= 1;
            const sib = &siblings[step];
            const sib_idx: u16 = if (cur_idx % 2 == 1) cur_idx + 1 else cur_idx - 1;
            path_idx[path_len] = cur_idx;
            path_hash[path_len] = cur_hash;
            sib_idx_arr[path_len] = sib_idx;
            path_len += 1;

            cur_hash = if (cur_idx % 2 == 1)
                blake3.hash_pair_fast(&cur_hash, sib)
            else
                blake3.hash_pair_fast(sib, &cur_hash);
            cur_idx = (cur_idx - 1) / 2;
        }
        if (!std.mem.eql(u8, &cur_hash, expected_root)) return false;

        self.reset(expected_root, depth);
        var i: u8 = 0;
        while (i < path_len) : (i += 1) {
            self.set_node(path_idx[i], &path_hash[i]);
            self.set_node(sib_idx_arr[i], &siblings[siblings.len - 1 - i]);
        }
        return true;
    }

    fn verify_with_cache(
        self: *VerifiedMerkleCache,
        leaf_hash: *const Hash20,
        leaf_idx: u16,
        siblings: []const Hash20,
        expected_root: *const Hash20,
        num_leaves: u16,
    ) bool {
        assert(self.has_root);
        assert(leaf_idx < num_leaves);

        const leaf_start: u16 = num_leaves - 1;
        var path_idx: [depth_max]u16 = undefined;
        var path_hash: [depth_max]Hash20 = undefined;
        var sib_idx_arr: [siblings_max]u16 = undefined;
        var path_len: u8 = 0;

        var cur_idx: u16 = leaf_start + leaf_idx;
        var cur_hash: Hash20 = leaf_hash.*;
        var step: u8 = @intCast(siblings.len);
        while (step > 0) {
            if (self.is_valid(cur_idx) and std.mem.eql(u8, &self.nodes[cur_idx], &cur_hash)) {
                if (self.check_remaining_siblings(cur_idx, siblings[0..step])) {
                    self.commit_verified_path(
                        path_idx[0..path_len],
                        path_hash[0..path_len],
                        sib_idx_arr[0..path_len],
                        siblings,
                    );
                    return true;
                }
                return false;
            }
            step -= 1;
            const sib = &siblings[step];
            const sib_idx: u16 = if (cur_idx % 2 == 1) cur_idx + 1 else cur_idx - 1;
            path_idx[path_len] = cur_idx;
            path_hash[path_len] = cur_hash;
            sib_idx_arr[path_len] = sib_idx;
            path_len += 1;

            cur_hash = if (cur_idx % 2 == 1)
                blake3.hash_pair_fast(&cur_hash, sib)
            else
                blake3.hash_pair_fast(sib, &cur_hash);
            cur_idx = (cur_idx - 1) / 2;
        }
        if (!std.mem.eql(u8, &cur_hash, expected_root)) return false;
        self.commit_verified_path(
            path_idx[0..path_len],
            path_hash[0..path_len],
            sib_idx_arr[0..path_len],
            siblings,
        );
        return true;
    }

    fn check_remaining_siblings(
        self: *const VerifiedMerkleCache,
        start_idx: u16,
        rem_siblings: []const Hash20,
    ) bool {
        assert(start_idx < node_cap);
        assert(rem_siblings.len < depth_max);
        var idx: u16 = start_idx;
        var s: u8 = @intCast(rem_siblings.len);
        while (s > 0) {
            s -= 1;
            const sib_idx: u16 = if (idx % 2 == 1) idx + 1 else idx - 1;
            if (!self.is_valid(sib_idx)) return false;
            if (!std.mem.eql(u8, &self.nodes[sib_idx], &rem_siblings[s])) return false;
            idx = (idx - 1) / 2;
        }
        return idx == 0;
    }

    fn commit_verified_path(
        self: *VerifiedMerkleCache,
        p_idx: []const u16,
        p_hash: []const Hash20,
        s_idx: []const u16,
        all_siblings: []const Hash20,
    ) void {
        assert(p_idx.len == p_hash.len);
        assert(p_idx.len == s_idx.len);
        var i: usize = 0;
        while (i < p_idx.len) : (i += 1) {
            self.set_node(p_idx[i], &p_hash[i]);
            self.set_node(s_idx[i], &all_siblings[all_siblings.len - 1 - i]);
        }
    }
};

/// Complete binary heap Merkle tree backed by static startup memory.
pub const MerkleTree = struct {
    nodes: []Hash20,
    depth_cap: u8,
    depth: u8,
    tree_len: u16,
    leaf_start_idx: u16,

    pub fn init(
        target: *MerkleTree,
        allocator: std.mem.Allocator,
        depth_cap: u8,
    ) !void {
        assert(depth_cap >= depth_min);
        assert(depth_cap <= depth_max);

        const cap_leaves: u16 = @as(u16, 1) << @intCast(depth_cap - 1);
        const cap_nodes: u16 = (cap_leaves * 2) - 1;
        const nodes = try allocator.alloc(Hash20, cap_nodes);
        @memset(nodes, [_]u8{0} ** 20);

        target.* = .{
            .nodes = nodes,
            .depth_cap = depth_cap,
            .depth = 0,
            .tree_len = 0,
            .leaf_start_idx = 0,
        };
        assert(target.nodes.len == cap_nodes);
    }

    pub fn build(self: *MerkleTree, leaf_hashes: []const Hash20, depth: u8) void {
        assert(depth >= depth_min);
        assert(depth <= self.depth_cap);

        const num_leaves: u16 = @as(u16, 1) << @intCast(depth - 1);
        assert(leaf_hashes.len <= num_leaves);

        const tree_len: u16 = (num_leaves * 2) - 1;
        const leaf_start: u16 = tree_len - num_leaves;
        assert(tree_len <= self.nodes.len);

        const count: u16 = @intCast(leaf_hashes.len);
        @memcpy(self.nodes[leaf_start .. leaf_start + count], leaf_hashes);
        if (count < num_leaves) {
            @memset(self.nodes[leaf_start + count .. tree_len], [_]u8{0} ** 20);
        }

        var level_start: u16 = leaf_start;
        var level_len: u16 = num_leaves;
        var active_count: u16 = count;
        var height: u8 = 0;

        while (level_len > 1) {
            const parent_len: u16 = level_len / 2;
            const parent_start: u16 = level_start - parent_len;
            const active_parents: u16 = (active_count + 1) / 2;
            height += 1;

            if (active_parents > 0) {
                const child_slice = self.nodes[level_start .. level_start + active_parents * 2];
                const parent_slice = self.nodes[parent_start .. parent_start + active_parents];
                blake3.hash_pairs_batch(child_slice, parent_slice);
            }
            if (active_parents < parent_len) {
                @memset(
                    self.nodes[parent_start + active_parents .. parent_start + parent_len],
                    zero_subtree_hashes[height],
                );
            }

            level_start = parent_start;
            level_len = parent_len;
            active_count = active_parents;
        }

        self.depth = depth;
        self.tree_len = tree_len;
        self.leaf_start_idx = leaf_start;
        assert(self.leaf_start_idx + num_leaves == self.tree_len);
    }

    pub fn root(self: *const MerkleTree) Hash20 {
        assert(self.depth >= depth_min);
        assert(self.tree_len >= 1);
        return self.nodes[0];
    }

    /// Writes top-to-bottom siblings for `leaf_idx` into `out_siblings`.
    pub fn proof(self: *const MerkleTree, leaf_idx: u16, out_siblings: []Hash20) u8 {
        assert(self.depth >= depth_min);
        const num_leaves: u16 = self.tree_len - self.leaf_start_idx;
        assert(leaf_idx < num_leaves);

        const sibling_count: u8 = self.depth - 1;
        assert(out_siblings.len >= sibling_count);

        var current_idx: u16 = self.leaf_start_idx + leaf_idx;
        var write_pos: u8 = sibling_count;
        while (current_idx > 0) {
            write_pos -= 1;
            const sib_idx: u16 = if (current_idx % 2 == 1)
                current_idx + 1
            else
                current_idx - 1;
            out_siblings[write_pos] = self.nodes[sib_idx];
            current_idx = (current_idx - 1) / 2;
        }

        assert(write_pos == 0);
        return sibling_count;
    }
};

test "fast BLAKE3 leaf, pair, and SIMD strided batch match std.crypto.hash.Blake3" {
    var prng = stdx.Prng.from_seed(0xB1A3_0001);
    var buf: [2100]u8 = undefined;
    prng.fill(&buf);

    const lengths = [_]usize{
        0, 1, 39, 40, 63, 64, 65, 512, 1023, 1024, 1025, 1143, 1159, 1440, 2048, 2049,
    };
    for (lengths) |len| {
        var expected: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(buf[0..len], &expected, .{});
        const got = hash_leaf(buf[0..len]);
        try std.testing.expectEqualSlices(u8, expected[0..20], &got);
    }

    var stride_buf: [37 * 1164]u8 = undefined;
    prng.fill(&stride_buf);
    var batch_out: [37]Hash20 = undefined;
    hash_leaves_strided(&stride_buf, 1164, 1159, 37, &batch_out);
    var i: usize = 0;
    while (i < 37) : (i += 1) {
        var expected: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(stride_buf[i * 1164 ..][0..1159], &expected, .{});
        try std.testing.expectEqualSlices(u8, expected[0..20], &batch_out[i]);
    }
}

test "merkle tree builds, proves, caches, and rejects tampered leaves or siblings" {
    var backing: [32 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var tree: MerkleTree = undefined;
    try tree.init(static_alloc.allocator(), 6);
    static_alloc.seal();

    var leaves: [21]Hash20 = undefined;
    var i: u8 = 0;
    while (i < 21) : (i += 1) {
        leaves[i] = hash_leaf(&[_]u8{ 'c', i, i ^ 0x5A });
    }
    tree.build(&leaves, 6);
    const root_hash = tree.root();

    var cache: VerifiedMerkleCache = .{};
    var siblings: [siblings_max]Hash20 = undefined;
    var idx: u16 = 0;
    while (idx < leaves.len) : (idx += 1) {
        const sib_len = tree.proof(idx, &siblings);
        try std.testing.expectEqual(@as(u8, 5), sib_len);
        const computed = compute_root(&leaves[idx], idx, siblings[0..sib_len]).?;
        try std.testing.expectEqualSlices(u8, &root_hash, &computed);
        try std.testing.expect(
            cache.verify_proof(&leaves[idx], idx, siblings[0..sib_len], &root_hash),
        );
    }

    // Negative space: tampered leaf and tampered sibling both fail even with warm cache.
    const sib_len = tree.proof(0, &siblings);
    var bad_leaf = leaves[0];
    bad_leaf[0] ^= 0x01;
    try std.testing.expect(!cache.verify_proof(&bad_leaf, 0, siblings[0..sib_len], &root_hash));
    var bad_sibs = siblings;
    bad_sibs[2][0] ^= 0x80;
    try std.testing.expect(!cache.verify_proof(&leaves[0], 0, bad_sibs[0..sib_len], &root_hash));
    try std.testing.expect(compute_root(&leaves[0], 32, siblings[0..sib_len]) == null);
}
