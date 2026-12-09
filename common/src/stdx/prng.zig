const std = @import("std");
const assert = @import("assert.zig").assert;
const comptime_assert = @import("assert.zig").comptime_assert;

/// Exact rational probability for deterministic fault injection without floats.
pub const Ratio = struct {
    numerator: u64,
    denominator: u64,

    pub fn init(numerator: u64, denominator: u64) Ratio {
        assert(denominator > 0);
        assert(numerator <= denominator);
        return .{
            .numerator = numerator,
            .denominator = denominator,
        };
    }

    pub fn zero() Ratio {
        const result = Ratio.init(0, 1);
        assert(result.numerator == 0);
        assert(result.denominator == 1);
        return result;
    }
};

/// 256-bit ChaCha20IETF CSPRNG with deterministic seeding for tests/simulation and
/// 256-bit OS entropy seeding (`from_seed_bytes`) plus independent stream `fork`ing.
pub const Prng = struct {
    key: [32]u8,
    counter: u64,
    block: [64]u8,
    block_pos: u8,

    comptime {
        comptime_assert(@sizeOf([32]u8) == std.crypto.stream.chacha.ChaCha20IETF.key_length);
        comptime_assert(@sizeOf([64]u8) == std.crypto.stream.chacha.ChaCha20IETF.block_length);
    }

    pub fn from_seed(seed: u64) Prng {
        const seed_bytes = std.mem.toBytes(seed);
        var key: [32]u8 = undefined;
        std.crypto.hash.Blake3.hash(&seed_bytes, &key, .{ .key = null });
        const prng = Prng.from_seed_bytes(&key);
        assert(prng.counter == 0);
        assert(prng.block_pos == 64);
        return prng;
    }

    pub fn from_seed_bytes(key: *const [32]u8) Prng {
        assert(key.len == 32);
        const prng = Prng{
            .key = key.*,
            .counter = 0,
            .block = [_]u8{0} ** 64,
            .block_pos = 64,
        };
        assert(prng.counter == 0);
        assert(prng.block_pos == 64);
        return prng;
    }

    pub fn fork(self: *Prng) Prng {
        assert(self.block_pos <= 64);
        var child_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &child_key);
        self.fill(&child_key);
        const child = Prng.from_seed_bytes(&child_key);
        assert(child.counter == 0);
        assert(child.block_pos == 64);
        return child;
    }

    fn refill(self: *Prng) void {
        assert(self.block_pos <= 64);
        assert(self.counter < std.math.maxInt(u64));
        @memset(&self.block, 0);
        const counter_lo: u32 = @truncate(self.counter);
        const counter_hi: u32 = @truncate(self.counter >> 32);
        var nonce = [_]u8{0} ** 12;
        std.mem.writeInt(u32, nonce[4..8], counter_hi, .little);
        std.crypto.stream.chacha.ChaCha20IETF.xor(
            &self.block,
            &self.block,
            counter_lo,
            self.key,
            nonce,
        );
        self.counter += 1;
        self.block_pos = 0;
        assert(self.block_pos == 0);
    }

    pub fn next_u64(self: *Prng) u64 {
        assert(self.block_pos <= 64);
        if (self.block_pos + 8 > 64) {
            self.refill();
        }
        assert(self.block_pos + 8 <= 64);
        const start: usize = self.block_pos;
        const output = std.mem.readInt(u64, self.block[start..][0..8], .little);
        self.block_pos += 8;
        assert(self.block_pos <= 64);
        return output;
    }

    pub fn int(self: *Prng, comptime T: type) T {
        comptime_assert(@typeInfo(T) == .int);
        comptime_assert(@typeInfo(T).int.signedness == .unsigned);
        comptime_assert(@bitSizeOf(T) <= 64);

        const raw = self.next_u64();
        const result: T = @truncate(raw);
        assert(@bitSizeOf(T) <= 64);
        assert(@as(u64, result) <= std.math.maxInt(T));
        return result;
    }

    pub fn int_inclusive(self: *Prng, comptime T: type, max: T) T {
        comptime_assert(@typeInfo(T) == .int);
        comptime_assert(@typeInfo(T).int.signedness == .unsigned);
        comptime_assert(@bitSizeOf(T) <= 64);

        if (max == std.math.maxInt(T)) {
            const full = self.int(T);
            assert(full <= max);
            return full;
        }

        const bound: u64 = @as(u64, max) + 1;
        assert(bound > 0);
        const sampled = self.uint_less_than(bound);
        assert(sampled <= max);
        return @intCast(sampled);
    }

    pub fn range_inclusive(self: *Prng, comptime T: type, min: T, max: T) T {
        assert(min <= max);
        const span = max - min;
        const offset = self.int_inclusive(T, span);
        const result = min + offset;
        assert(result >= min);
        assert(result <= max);
        return result;
    }

    pub fn boolean(self: *Prng) bool {
        const bit = self.next_u64() & 1;
        assert(bit <= 1);
        return bit == 1;
    }

    pub fn chance(self: *Prng, ratio: Ratio) bool {
        assert(ratio.denominator > 0);
        assert(ratio.numerator <= ratio.denominator);
        if (ratio.numerator == 0) return false;
        if (ratio.numerator == ratio.denominator) return true;
        return self.uint_less_than(ratio.denominator) < ratio.numerator;
    }

    pub fn fill(self: *Prng, target: []u8) void {
        var offset: u64 = 0;
        const target_len: u64 = @intCast(target.len);
        while (offset < target_len) {
            const word = self.next_u64();
            const word_bytes = std.mem.toBytes(word);
            const remaining = target_len - offset;
            const copy_len: usize = @intCast(@min(remaining, @as(u64, 8)));
            const start_index: usize = @intCast(offset);
            @memcpy(target[start_index .. start_index + copy_len], word_bytes[0..copy_len]);
            offset += copy_len;
        }
        assert(offset == target_len);
        assert(target.len == @as(usize, @intCast(offset)));
    }

    pub fn enum_uniform(self: *Prng, comptime E: type) E {
        comptime_assert(@typeInfo(E) == .@"enum");
        const fields = comptime std.meta.fields(E);
        comptime_assert(fields.len > 0);
        const index = self.uint_less_than(fields.len);
        assert(index < fields.len);
        const result: E = @enumFromInt(index);
        assert(@intFromEnum(result) == index);
        return result;
    }

    fn uint_less_than(self: *Prng, bound: u64) u64 {
        assert(bound > 0);
        const threshold = (0 -% bound) % bound;
        var iterations: u32 = 0;
        const iterations_max: u32 = 1024;
        while (iterations < iterations_max) : (iterations += 1) {
            const value = self.next_u64();
            if (value >= threshold) {
                const result = value % bound;
                assert(result < bound);
                return result;
            }
        }
        unreachable;
    }
};

test "prng is deterministic and respects range and ratio bounds" {
    var first = Prng.from_seed(42);
    var second = Prng.from_seed(42);

    var index: u32 = 0;
    while (index < 64) : (index += 1) {
        try std.testing.expectEqual(first.next_u64(), second.next_u64());
    }

    var hits: u32 = 0;
    var step: u32 = 0;
    while (step < 1000) : (step += 1) {
        const value = first.range_inclusive(u16, 10, 20);
        try std.testing.expect(value >= 10 and value <= 20);
        if (first.chance(Ratio.init(1, 2))) hits += 1;
    }
    try std.testing.expect(hits > 400 and hits < 600);
    try std.testing.expect(!first.chance(Ratio.zero()));
    try std.testing.expect(first.chance(Ratio.init(1, 1)));
}

test "prng ChaCha20 supports 256-bit seed bytes and independent forked streams" {
    const key_a = [_]u8{0x11} ** 32;
    var key_b = [_]u8{0x11} ** 32;
    key_b[31] = 0x12;

    var prng_a1 = Prng.from_seed_bytes(&key_a);
    var prng_a2 = Prng.from_seed_bytes(&key_a);
    var prng_b = Prng.from_seed_bytes(&key_b);

    var same_bytes_a1: [128]u8 = undefined;
    var same_bytes_a2: [128]u8 = undefined;
    var diff_bytes_b: [128]u8 = undefined;
    prng_a1.fill(&same_bytes_a1);
    prng_a2.fill(&same_bytes_a2);
    prng_b.fill(&diff_bytes_b);
    try std.testing.expectEqualSlices(u8, &same_bytes_a1, &same_bytes_a2);
    try std.testing.expect(!std.mem.eql(u8, &same_bytes_a1, &diff_bytes_b));

    var parent = Prng.from_seed(0xC0FFEE);
    var child_1 = parent.fork();
    var child_2 = parent.fork();
    const p_val = parent.next_u64();
    const c1_val = child_1.next_u64();
    const c2_val = child_2.next_u64();
    try std.testing.expect(p_val != c1_val);
    try std.testing.expect(p_val != c2_val);
    try std.testing.expect(c1_val != c2_val);

    var parent_replay = Prng.from_seed(0xC0FFEE);
    var child_1_replay = parent_replay.fork();
    var child_2_replay = parent_replay.fork();
    try std.testing.expectEqual(p_val, parent_replay.next_u64());
    try std.testing.expectEqual(c1_val, child_1_replay.next_u64());
    try std.testing.expectEqual(c2_val, child_2_replay.next_u64());
}
