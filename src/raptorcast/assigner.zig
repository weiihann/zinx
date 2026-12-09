const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const raptor = @import("raptor");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

/// Maximum validator set size matching `monad-validator::MAX_VALIDATOR_SET_SIZE`.
pub const validator_set_size_max: u16 = 300;
/// Maximum nodes in a broadcast group for static routing buffers.
pub const group_nodes_max: u16 = 512;
/// Coarse timestamp bucket width in milliseconds used in deterministic seed derivation.
pub const timestamp_bucket_ms: u64 = 2048;
/// Maximum rejection iterations for Lemire u32 uniform sampling.
const uniform_sample_iters_max: u32 = 1024;

comptime {
    comptime_assert(validator_set_size_max == 300);
    comptime_assert(group_nodes_max >= validator_set_size_max);
    comptime_assert(timestamp_bucket_ms == 2048);
    comptime_assert(std.math.isPowerOfTwo(timestamp_bucket_ms));
}

pub const Error = error{
    TooManyNodes,
    TooManyChunks,
    ZeroStake,
    BufferTooSmall,
    ArithmeticOverflow,
};

/// Fixed-point redundancy factor with 11 fractional bits (`FixedU16<U11>` in `monad-raptorcast`).
/// Range is `[0, 31.99951171875]`; step is `1 / 2048`.
pub const Redundancy = struct {
    bits: u16,

    pub const frac_bits: u5 = 11;
    pub const scale_denom: u32 = @as(u32, 1) << frac_bits;
    pub const zero: Redundancy = .{ .bits = 0 };
    pub const deterministic_default: Redundancy = from_fract(2, 50);
    pub const regular_max: Redundancy = from_u8(3);

    comptime {
        comptime_assert(scale_denom == 2048);
        comptime_assert(deterministic_default.bits == 5120);
        comptime_assert(regular_max.bits == 6144);
    }

    pub fn from_u8(int_part: u8) Redundancy {
        assert(int_part <= 31);
        const bits: u16 = @as(u16, int_part) << frac_bits;
        assert((bits >> frac_bits) == int_part);
        return .{ .bits = bits };
    }

    pub fn from_fract(int_part: u8, hundredths: u8) Redundancy {
        assert(int_part < 31);
        assert(hundredths < 100);
        const int_bits: u16 = @as(u16, int_part) << frac_bits;
        const dec_bits: u16 = @intCast((@as(u32, hundredths) << frac_bits) / 100);
        return .{ .bits = int_bits + dec_bits };
    }

    pub fn scale(self: Redundancy, base: u32) ?u32 {
        assert(scale_denom == 2048);
        const prod = @as(u64, self.bits) * @as(u64, base);
        const scaled = (prod + (@as(u64, scale_denom) - 1)) / @as(u64, scale_denom);
        assert(scaled * @as(u64, scale_denom) >= prod);
        return std.math.cast(u32, scaled);
    }
};

/// Bit-exact `rand_chacha 0.3.1` `ChaCha20Rng` (20 rounds, 64-bit counter, 0 stream).
/// Produces the exact little-endian `u32` stream required by `MATCH-003`.
pub const ChaCha20Rng = struct {
    key: [8]u32,
    block_counter: u64,
    buffer: [16]u32,
    word_index: u8,

    const sigma: [4]u32 = .{ 0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574 };

    pub fn from_seed(seed: *const [32]u8) ChaCha20Rng {
        var key: [8]u32 = undefined;
        var idx: u8 = 0;
        while (idx < 8) : (idx += 1) {
            const off: usize = @as(usize, idx) * 4;
            key[idx] = std.mem.readInt(u32, seed[off..][0..4], .little);
        }
        assert(idx == 8);
        const rng = ChaCha20Rng{
            .key = key,
            .block_counter = 0,
            .buffer = [_]u32{0} ** 16,
            .word_index = 16,
        };
        assert(rng.word_index == 16);
        return rng;
    }

    pub fn next_u32(self: *ChaCha20Rng) u32 {
        assert(self.word_index <= 16);
        if (self.word_index == 16) {
            self.refill_block();
        }
        assert(self.word_index < 16);
        const word = self.buffer[self.word_index];
        self.word_index += 1;
        return word;
    }

    /// Samples uniformly in `[0, bound)` matching `rand 0.8.6` `UniformInt::<u32>::sample_single`.
    pub fn gen_range_u32(self: *ChaCha20Rng, bound: u32) u32 {
        assert(bound > 0);
        const leading: u5 = @intCast(@clz(bound));
        const zone: u32 = (bound << leading) -% 1;

        var iter: u32 = 0;
        while (iter < uniform_sample_iters_max) : (iter += 1) {
            const sample = self.next_u32();
            const prod: u64 = @as(u64, sample) * @as(u64, bound);
            const hi: u32 = @intCast(prod >> 32);
            const lo: u32 = @truncate(prod);
            if (lo <= zone) {
                assert(hi < bound);
                return hi;
            }
        }
        unreachable;
    }

    /// Shuffles `items` in-place matching `rand 0.8.6` `SliceRandom::shuffle` (`MATCH-003`).
    pub fn shuffle_slice(self: *ChaCha20Rng, comptime T: type, items: []T) void {
        assert(items.len <= std.math.maxInt(u32));
        if (items.len <= 1) return;

        var i: u32 = @intCast(items.len - 1);
        while (i > 0) : (i -= 1) {
            const j = self.gen_range_u32(i + 1);
            const tmp = items[i];
            items[i] = items[j];
            items[j] = tmp;
        }
        assert(i == 0);
    }

    pub fn shuffle_u16(self: *ChaCha20Rng, items: []u16) void {
        assert(items.len <= std.math.maxInt(u32));
        self.shuffle_slice(u16, items);
        assert(self.word_index <= 16);
    }

    fn refill_block(self: *ChaCha20Rng) void {
        assert(self.word_index == 16);
        var state: [16]u32 = .{
            sigma[0],
            sigma[1],
            sigma[2],
            sigma[3],
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            @truncate(self.block_counter),
            @intCast(self.block_counter >> 32),
            0,
            0,
        };
        const initial = state;

        var double_round: u8 = 0;
        while (double_round < 10) : (double_round += 1) {
            quarter_round(&state, 0, 4, 8, 12);
            quarter_round(&state, 1, 5, 9, 13);
            quarter_round(&state, 2, 6, 10, 14);
            quarter_round(&state, 3, 7, 11, 15);
            quarter_round(&state, 0, 5, 10, 15);
            quarter_round(&state, 1, 6, 11, 12);
            quarter_round(&state, 2, 7, 8, 13);
            quarter_round(&state, 3, 4, 9, 14);
        }

        var w: u8 = 0;
        while (w < 16) : (w += 1) {
            self.buffer[w] = state[w] +% initial[w];
        }
        self.block_counter +%= 1;
        self.word_index = 0;
        assert(double_round == 10);
    }
};

fn quarter_round(state: *[16]u32, a: u8, b: u8, c: u8, d: u8) void {
    assert(a < 16 and b < 16);
    assert(c < 16 and d < 16);

    state[a] +%= state[b];
    state[d] = std.math.rotl(u32, state[d] ^ state[a], 16);
    state[c] +%= state[d];
    state[b] = std.math.rotl(u32, state[b] ^ state[c], 12);
    state[a] +%= state[b];
    state[d] = std.math.rotl(u32, state[d] ^ state[a], 8);
    state[c] +%= state[d];
    state[b] = std.math.rotl(u32, state[b] ^ state[c], 7);
}

/// Fills `out` with `0..out.len` and shuffles using `ChaCha20Rng::from_seed(seed)`.
pub fn shuffle_indices(seed: *const [32]u8, out: []u16) void {
    assert(out.len <= std.math.maxInt(u16));
    const count: u16 = @intCast(out.len);
    var i: u16 = 0;
    while (i < count) : (i += 1) {
        out[i] = i;
    }
    var rng = ChaCha20Rng.from_seed(seed);
    rng.shuffle_u16(out);
    assert(i == count);
}

/// Derives the 32-byte deterministic shuffle seed:
/// `round_le(8) || (unix_ts_ms / 2048)_le(8) || author_compressed_pk[1..17](16)`.
pub fn derive_seed(
    round: u64,
    unix_ts_ms: u64,
    author_compressed_pk: *const [crypto.compressed_public_key_bytes]u8,
) [32]u8 {
    assert(author_compressed_pk[0] == 0x02 or author_compressed_pk[0] == 0x03);
    var seed: [32]u8 = undefined;
    std.mem.writeInt(u64, seed[0..8], round, .little);
    const coarse_ts: u64 = @divFloor(unix_ts_ms, timestamp_bucket_ms);
    std.mem.writeInt(u64, seed[8..16], coarse_ts, .little);
    @memcpy(seed[16..32], author_compressed_pk[1..17]);
    assert(seed.len == 32);
    return seed;
}

pub const ValidatorStake = struct {
    node: crypto.PublicKey,
    stake: u256,
};

pub const RemainingObligation = struct {
    node_index: u16,
    remaining: u32,
};

pub const ChunkRouting = struct {
    recipient: crypto.PublicKey,
    recipient_index: u16,
    nodes: []const crypto.PublicKey,

    /// Writes all rebroadcast targets (every node except `recipient_index`) into `out`.
    pub fn write_rebroadcast_targets(self: *const ChunkRouting, out: []crypto.PublicKey) u16 {
        assert(self.recipient_index < self.nodes.len);
        const node_count: u16 = @intCast(self.nodes.len);
        const expected: u16 = node_count - 1;
        assert(out.len >= expected);

        var write_idx: u16 = 0;
        var idx: u16 = 0;
        while (idx < node_count) : (idx += 1) {
            if (idx == self.recipient_index) continue;
            out[write_idx] = self.nodes[idx];
            write_idx += 1;
        }
        assert(write_idx == expected);
        return write_idx;
    }
};

/// Static-memory chunk-to-recipient assignment table.
pub const ChunkAssignment = struct {
    nodes: []crypto.PublicKey,
    node_count: u16,
    target_node_indices: []u16,
    chunk_count: u16,

    pub fn init_buffers(
        nodes_buf: []crypto.PublicKey,
        targets_buf: []u16,
    ) ChunkAssignment {
        assert(nodes_buf.len <= std.math.maxInt(u16));
        assert(targets_buf.len <= raptor.max_triples);
        return .{
            .nodes = nodes_buf,
            .node_count = 0,
            .target_node_indices = targets_buf,
            .chunk_count = 0,
        };
    }

    pub fn reset(self: *ChunkAssignment) void {
        assert(self.node_count <= self.nodes.len);
        assert(self.chunk_count <= self.target_node_indices.len);
        self.node_count = 0;
        self.chunk_count = 0;
    }

    pub fn assign_unicast(
        self: *ChunkAssignment,
        recipient: *const crypto.PublicKey,
        num_chunks_val: u16,
    ) Error!void {
        assert(self.nodes.len <= std.math.maxInt(u16));
        if (self.nodes.len < 1) return error.BufferTooSmall;
        if (num_chunks_val > self.target_node_indices.len) return error.BufferTooSmall;
        if (num_chunks_val > raptor.max_triples) return error.TooManyChunks;

        self.nodes[0] = recipient.*;
        self.node_count = 1;
        @memset(self.target_node_indices[0..num_chunks_val], 0);
        self.chunk_count = num_chunks_val;
        assert(self.chunk_count == num_chunks_val);
    }

    pub fn num_chunks(self: *const ChunkAssignment) u16 {
        assert(self.chunk_count <= self.target_node_indices.len);
        assert(self.node_count <= self.nodes.len);
        return self.chunk_count;
    }

    pub fn resolve_chunk_id(self: *const ChunkAssignment, chunk_id: u16) ?ChunkRouting {
        assert(self.node_count <= self.nodes.len);
        assert(self.chunk_count <= self.target_node_indices.len);
        if (chunk_id >= self.chunk_count) return null;

        const node_index = self.target_node_indices[chunk_id];
        assert(node_index < self.node_count);
        return .{
            .recipient = self.nodes[node_index],
            .recipient_index = node_index,
            .nodes = self.nodes[0..self.node_count],
        };
    }

    fn set_nodes(self: *ChunkAssignment, src: []const crypto.PublicKey) Error!void {
        assert(src.len <= std.math.maxInt(u16));
        if (src.len > self.nodes.len) return error.BufferTooSmall;
        @memcpy(self.nodes[0..src.len], src);
        self.node_count = @intCast(src.len);
        self.chunk_count = 0;
        assert(self.node_count == src.len);
    }

    fn push_target(self: *ChunkAssignment, node_index: u16) Error!void {
        assert(node_index < self.node_count);
        if (self.chunk_count >= self.target_node_indices.len) return error.BufferTooSmall;
        if (self.chunk_count >= raptor.max_triples) return error.TooManyChunks;
        self.target_node_indices[self.chunk_count] = node_index;
        self.chunk_count += 1;
        assert(self.chunk_count <= self.target_node_indices.len);
    }
};

pub fn even_partition_num_chunks(num_base_symbols: u32, redundancy: Redundancy) ?u32 {
    assert(Redundancy.scale_denom == 2048);
    const scaled = redundancy.scale(num_base_symbols) orelse return null;
    assert(scaled >= num_base_symbols or redundancy.bits < Redundancy.scale_denom);
    return scaled;
}

/// Round-robin even partition used for Secondary (full-node) deterministic RaptorCast.
pub const EvenPartition = struct {
    nodes: []crypto.PublicKey,
    count: u16,

    pub fn init(buf: []crypto.PublicKey, members: []const crypto.PublicKey) Error!EvenPartition {
        assert(buf.len <= std.math.maxInt(u16));
        if (members.len > buf.len) return error.BufferTooSmall;
        if (members.len > group_nodes_max) return error.TooManyNodes;

        @memcpy(buf[0..members.len], members);
        const count: u16 = @intCast(members.len);
        assert(count == members.len);
        return .{ .nodes = buf, .count = count };
    }

    pub fn shuffle(self: *EvenPartition, seed: *const [32]u8) void {
        assert(self.count <= self.nodes.len);
        var rng = ChaCha20Rng.from_seed(seed);
        rng.shuffle_slice(crypto.PublicKey, self.nodes[0..self.count]);
        assert(self.count <= self.nodes.len);
    }

    pub fn assign(
        self: *const EvenPartition,
        num_base_symbols: u32,
        redundancy: Redundancy,
        out: *ChunkAssignment,
    ) Error!void {
        assert(self.count <= self.nodes.len);
        const num_symbols = even_partition_num_chunks(num_base_symbols, redundancy) orelse {
            return error.TooManyChunks;
        };
        if (num_symbols > raptor.max_triples) return error.TooManyChunks;

        try out.set_nodes(self.nodes[0..self.count]);
        if (self.count == 0) return;

        var chunk_id: u32 = 0;
        while (chunk_id < num_symbols) : (chunk_id += 1) {
            const node_index: u16 = @intCast(chunk_id % @as(u32, self.count));
            try out.push_target(node_index);
        }
        assert(out.chunk_count == num_symbols);
    }
};

pub fn stake_partition_num_chunks_hint(
    num_base_symbols: u32,
    redundancy: Redundancy,
    group_size: u32,
) ?u32 {
    assert(Redundancy.scale_denom == 2048);
    if (group_size == 0) return null;
    const num_validators: u32 = group_size - 1;
    const scaled = redundancy.scale(num_base_symbols) orelse return null;
    const hint = std.math.add(u32, scaled, num_validators) catch return null;
    assert(hint >= scaled);
    return hint;
}

/// Stake-proportional round-robin partition used for Primary deterministic RaptorCast.
pub const StakePartition = struct {
    validators: []ValidatorStake,
    count: u16,
    total_stake: u256,

    pub const Obligation = struct {
        whole: u32,
        has_remainder: bool,
    };

    pub fn init_excluding_author(
        buf: []ValidatorStake,
        members: []const ValidatorStake,
        author: *const crypto.PublicKey,
    ) Error!StakePartition {
        assert(buf.len <= std.math.maxInt(u16));
        if (members.len > validator_set_size_max) return error.TooManyNodes;

        var count: u16 = 0;
        var total_stake: u256 = 0;
        for (members) |member| {
            if (member.node.eql(author)) continue;
            if (member.stake == 0) return error.ZeroStake;
            if (count >= buf.len) return error.BufferTooSmall;

            buf[count] = member;
            count += 1;
            total_stake = std.math.add(u256, total_stake, member.stake) catch {
                return error.ArithmeticOverflow;
            };
        }
        assert((count == 0) == (total_stake == 0));
        return .{ .validators = buf, .count = count, .total_stake = total_stake };
    }

    pub fn shuffle(self: *StakePartition, seed: *const [32]u8) void {
        assert(self.count <= self.validators.len);
        var rng = ChaCha20Rng.from_seed(seed);
        rng.shuffle_slice(ValidatorStake, self.validators[0..self.count]);
        assert((self.count == 0) == (self.total_stake == 0));
    }

    pub fn obligation(
        self: *const StakePartition,
        num_scaled_symbols: u32,
        stake: u256,
    ) ?Obligation {
        assert(stake > 0);
        assert(self.total_stake > 0);
        const prod = std.math.mul(u256, stake, @as(u256, num_scaled_symbols)) catch return null;
        const quo_u256 = @divFloor(prod, self.total_stake);
        const rem_u256 = prod % self.total_stake;
        const whole = std.math.cast(u32, quo_u256) orelse return null;
        return .{ .whole = whole, .has_remainder = rem_u256 != 0 };
    }

    pub fn total_chunks(
        self: *const StakePartition,
        num_base_symbols: u32,
        redundancy: Redundancy,
    ) Error!u32 {
        assert(self.count <= self.validators.len);
        if (self.count == 0) return 0;
        const scaled = redundancy.scale(num_base_symbols) orelse return error.TooManyChunks;

        var total: u32 = 0;
        var i: u16 = 0;
        while (i < self.count) : (i += 1) {
            const ob = self.obligation(scaled, self.validators[i].stake) orelse {
                return error.TooManyChunks;
            };
            const chunks = std.math.add(u32, ob.whole, @intFromBool(ob.has_remainder)) catch {
                return error.TooManyChunks;
            };
            total = std.math.add(u32, total, chunks) catch return error.TooManyChunks;
        }
        assert(total >= scaled);
        return total;
    }

    pub fn assign(
        self: *const StakePartition,
        num_base_symbols: u32,
        redundancy: Redundancy,
        remaining_buf: []RemainingObligation,
        out: *ChunkAssignment,
    ) Error!void {
        assert(self.count <= self.validators.len);
        if (self.count > out.nodes.len) return error.BufferTooSmall;
        if (self.count > remaining_buf.len) return error.BufferTooSmall;

        var i: u16 = 0;
        while (i < self.count) : (i += 1) {
            out.nodes[i] = self.validators[i].node;
        }
        out.node_count = self.count;
        out.chunk_count = 0;
        if (self.count == 0) return;

        const scaled = redundancy.scale(num_base_symbols) orelse return error.TooManyChunks;
        const active_count = try self.populate_obligations(scaled, remaining_buf);
        try emit_round_robin(remaining_buf, active_count, out);
        assert(out.chunk_count >= scaled);
    }

    fn populate_obligations(
        self: *const StakePartition,
        num_scaled_symbols: u32,
        remaining_buf: []RemainingObligation,
    ) Error!u16 {
        assert(self.count <= remaining_buf.len);
        assert(self.total_stake > 0);
        var i: u16 = 0;
        while (i < self.count) : (i += 1) {
            const ob = self.obligation(num_scaled_symbols, self.validators[i].stake) orelse {
                return error.TooManyChunks;
            };
            const chunks = std.math.add(u32, ob.whole, @intFromBool(ob.has_remainder)) catch {
                return error.TooManyChunks;
            };
            remaining_buf[i] = .{ .node_index = i, .remaining = chunks };
        }
        return self.count;
    }
};

fn emit_round_robin(
    remaining_buf: []RemainingObligation,
    initial_count: u16,
    out: *ChunkAssignment,
) Error!void {
    assert(initial_count <= remaining_buf.len);
    var active: u16 = initial_count;
    var pass: u32 = 0;
    while (active > 0 and pass <= raptor.max_triples) : (pass += 1) {
        if (active == 1) {
            const entry = remaining_buf[0];
            var rem: u32 = 0;
            while (rem < entry.remaining) : (rem += 1) {
                try out.push_target(entry.node_index);
            }
            active = 0;
            break;
        }
        var write: u16 = 0;
        var read: u16 = 0;
        while (read < active) : (read += 1) {
            var entry = remaining_buf[read];
            if (entry.remaining == 0) continue;
            try out.push_target(entry.node_index);
            entry.remaining -= 1;
            if (entry.remaining > 0) {
                remaining_buf[write] = entry;
                write += 1;
            }
        }
        active = write;
    }
    assert(active == 0);
}

fn test_pubkey(seed_byte: u8) crypto.PublicKey {
    var secret = [_]u8{0} ** 32;
    secret[31] = seed_byte;
    const kp = crypto.KeyPair.from_secret_bytes(&secret) catch unreachable;
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    assert(seed_byte != 0);
    return kp.public_key;
}

test "chacha20 rng matches rand_chacha 0.3.1 RFC and crate test vectors" {
    const zero_seed = [_]u8{0} ** 32;
    var rng = ChaCha20Rng.from_seed(&zero_seed);
    const expected_block0 = [_]u32{
        0xade0b876, 0x903df1a0, 0xe56a5d40, 0x28bd8653,
        0xb819d2bd, 0x1aed8da0, 0xccef36a8, 0xc70d778b,
        0x7c5941da, 0x8d485751, 0x3fe02477, 0x374ad8b8,
        0xf4b8436a, 0x1ca11815, 0x69b687c3, 0x8665eeb2,
    };
    const expected_block1 = [_]u32{
        0xbee7079f, 0x7a385155, 0x7c97ba98, 0x0d082d73,
        0xa0290fcb, 0x6965e348, 0x3e53c612, 0xed7aee32,
        0x7621b729, 0x434ee69c, 0xb03371d5, 0xd539d874,
        0x281fed31, 0x45fb0a51, 0x1f0ae1ac, 0x6f4d794b,
    };
    for (expected_block0) |exp| {
        try std.testing.expectEqual(exp, rng.next_u32());
    }
    for (expected_block1) |exp| {
        try std.testing.expectEqual(exp, rng.next_u32());
    }
}

test "shuffle_indices matches Rust rand_chacha 0.3.1 + rand 0.8.6 oracle bit-for-bit (MATCH-003)" {
    const zero_seed = [_]u8{0} ** 32;
    var out10: [10]u16 = undefined;
    shuffle_indices(&zero_seed, &out10);
    const exp10 = [_]u16{ 7, 2, 4, 0, 9, 3, 5, 8, 6, 1 };
    try std.testing.expectEqualSlices(u16, &exp10, &out10);

    const seed42 = [_]u8{42} ** 32;
    var out3: [3]u16 = undefined;
    shuffle_indices(&seed42, &out3);
    const exp3 = [_]u16{ 2, 1, 0 };
    try std.testing.expectEqualSlices(u16, &exp3, &out3);

    var seq_seed: [32]u8 = undefined;
    for (&seq_seed, 0..) |*b, idx| b.* = @intCast(idx);
    var out16: [16]u16 = undefined;
    shuffle_indices(&seq_seed, &out16);
    const exp16 = [_]u16{ 1, 8, 14, 0, 15, 5, 2, 11, 12, 9, 13, 3, 10, 6, 4, 7 };
    try std.testing.expectEqualSlices(u16, &exp16, &out16);

    var xor_seed: [32]u8 = undefined;
    for (&xor_seed, 0..) |*b, idx| b.* = @as(u8, @intCast(idx)) ^ 0x5a;
    var out300: [300]u16 = undefined;
    shuffle_indices(&xor_seed, &out300);
    const exp300_head = [_]u16{
        98, 202, 163, 281, 42, 261, 280, 131, 90, 194, 158, 32, 89, 239, 286, 18,
    };
    const exp300_tail = [_]u16{ 84, 70, 71, 199, 253, 97, 213, 263 };
    try std.testing.expectEqualSlices(u16, &exp300_head, out300[0..16]);
    try std.testing.expectEqualSlices(u16, &exp300_tail, out300[292..300]);
}

test "derive_seed and partitions work with zero dynamic allocation" {
    const pk1 = test_pubkey(1);
    const pk2 = test_pubkey(2);
    const pk3 = test_pubkey(3);
    const pk4 = test_pubkey(4);

    const comp = pk1.to_compressed();
    const seed_a = derive_seed(42, 4096, &comp);
    const seed_b = derive_seed(42, 4096 + 2047, &comp);
    const seed_c = derive_seed(42, 4096 + 2048, &comp);
    try std.testing.expectEqualSlices(u8, &seed_a, &seed_b);
    try std.testing.expect(!std.mem.eql(u8, &seed_a, &seed_c));
    try std.testing.expectEqual(@as(u64, 42), std.mem.readInt(u64, seed_a[0..8], .little));
    try std.testing.expectEqual(@as(u64, 2), std.mem.readInt(u64, seed_a[8..16], .little));
    try std.testing.expectEqualSlices(u8, comp[1..17], seed_a[16..32]);

    // StakePartition round-robin with exact u256 arithmetic and rounding chunks.
    const members = [_]ValidatorStake{
        .{ .node = pk1, .stake = 100 },
        .{ .node = pk2, .stake = 300 },
        .{ .node = pk3, .stake = 100 },
        .{ .node = pk4, .stake = 200 },
    };
    var val_buf: [8]ValidatorStake = undefined;
    var part = try StakePartition.init_excluding_author(&val_buf, &members, &pk1);
    try std.testing.expectEqual(@as(u16, 3), part.count);
    try std.testing.expectEqual(@as(u256, 600), part.total_stake);

    var nodes_buf: [8]crypto.PublicKey = undefined;
    var targets_buf: [64]u16 = undefined;
    var rem_buf: [8]RemainingObligation = undefined;
    var assign_out = ChunkAssignment.init_buffers(&nodes_buf, &targets_buf);

    // 4 base * 2.5 = 10 scaled symbols across stakes (300, 100, 200) / 600:
    // pk2: 10*300/600 = 5 (rem 0) -> 5
    // pk3: 10*100/600 = 1 (rem 400) -> 2
    // pk4: 10*200/600 = 3 (rem 200) -> 4
    // Total = 11 chunks, round-robin: [0,1,2, 0,1,2, 0,2, 0,2, 0]
    try part.assign(4, Redundancy.deterministic_default, &rem_buf, &assign_out);
    try std.testing.expectEqual(@as(u16, 11), assign_out.num_chunks());
    const expected_idx = [_]u16{ 0, 1, 2, 0, 1, 2, 0, 2, 0, 2, 0 };
    try std.testing.expectEqualSlices(u16, &expected_idx, assign_out.target_node_indices[0..11]);

    const r0 = assign_out.resolve_chunk_id(0).?;
    try std.testing.expect(r0.recipient.eql(&pk2));
    var rb_buf: [4]crypto.PublicKey = undefined;
    const rb_len = r0.write_rebroadcast_targets(&rb_buf);
    try std.testing.expectEqual(@as(u16, 2), rb_len);
    try std.testing.expect(rb_buf[0].eql(&pk3));
    try std.testing.expect(rb_buf[1].eql(&pk4));
    try std.testing.expect(assign_out.resolve_chunk_id(11) == null);

    // EvenPartition test.
    var even_nodes: [4]crypto.PublicKey = undefined;
    var even = try EvenPartition.init(&even_nodes, &[_]crypto.PublicKey{ pk2, pk3, pk4 });
    try even.assign(2, Redundancy.from_u8(3), &assign_out);
    try std.testing.expectEqual(@as(u16, 6), assign_out.num_chunks());
    const expected_even = [_]u16{ 0, 1, 2, 0, 1, 2 };
    try std.testing.expectEqualSlices(u16, &expected_even, assign_out.target_node_indices[0..6]);
}
