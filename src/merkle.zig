const std = @import("std");
const stdx = @import("stdx");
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

pub fn hash_leaf(data: []const u8) Hash20 {
    var full: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(data, &full, .{});
    const result: Hash20 = full[0..20].*;
    assert(result.len == 20);
    assert(std.mem.eql(u8, &result, full[0..20]));
    return result;
}

pub fn hash_pair(left: *const Hash20, right: *const Hash20) Hash20 {
    var combined: [40]u8 = undefined;
    @memcpy(combined[0..20], left);
    @memcpy(combined[20..40], right);
    var full: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(&combined, &full, .{});
    const result: Hash20 = full[0..20].*;
    assert(result.len == 20);
    assert(std.mem.eql(u8, &result, full[0..20]));
    return result;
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
            current_hash = hash_pair(&current_hash, sibling);
        } else {
            current_hash = hash_pair(sibling, &current_hash);
        }
        current_idx = (current_idx - 1) / 2;
    }

    assert(current_idx == 0);
    return current_hash;
}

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

        @memset(self.nodes[0..tree_len], [_]u8{0} ** 20);
        var leaf_i: u16 = 0;
        const count: u16 = @intCast(leaf_hashes.len);
        while (leaf_i < count) : (leaf_i += 1) {
            self.nodes[leaf_start + leaf_i] = leaf_hashes[leaf_i];
        }

        var idx: u16 = leaf_start;
        while (idx > 0) {
            idx -= 1;
            const left = &self.nodes[(2 * idx) + 1];
            const right = &self.nodes[(2 * idx) + 2];
            self.nodes[idx] = hash_pair(left, right);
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

test "merkle tree builds, proves, and rejects invalid indices under static memory" {
    var backing: [16 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var tree: MerkleTree = undefined;
    try tree.init(static_alloc.allocator(), 6);
    static_alloc.seal();

    const leaves = [_]Hash20{
        hash_leaf("chunk-0"),
        hash_leaf("chunk-1"),
        hash_leaf("chunk-2"),
        hash_leaf("chunk-3"),
        hash_leaf("chunk-4"),
    };
    tree.build(&leaves, 4);

    var siblings: [siblings_max]Hash20 = undefined;
    var idx: u16 = 0;
    while (idx < leaves.len) : (idx += 1) {
        const sib_len = tree.proof(idx, &siblings);
        try std.testing.expectEqual(@as(u8, 3), sib_len);
        const computed = compute_root(&leaves[idx], idx, siblings[0..sib_len]).?;
        try std.testing.expectEqualSlices(u8, &tree.root(), &computed);
    }

    // Negative space: out-of-range leaf index returns null; tampered leaf mismatches root.
    try std.testing.expect(compute_root(&leaves[0], 8, siblings[0..3]) == null);
    var tampered = leaves[0];
    tampered[0] ^= 0x01;
    const sib_len = tree.proof(0, &siblings);
    const bad_root = compute_root(&tampered, 0, siblings[0..sib_len]).?;
    try std.testing.expect(!std.mem.eql(u8, &tree.root(), &bad_root));
}
