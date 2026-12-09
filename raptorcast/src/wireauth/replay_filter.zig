const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const window_words: u32 = 128;
pub const window_bits: u64 = @as(u64, window_words) * 64;

comptime {
    comptime_assert(window_words == 128);
    comptime_assert(window_bits == 8192);
}

pub const Error = error{
    NonceExhausted,
    NonceOutsideWindow,
    NonceDuplicate,
};

/// 8,192-bit sliding-window replay filter (`[128]u64`).
/// Enforces `DIV-004`: rejects `counter == std.math.maxInt(u64)` so `next` never saturates
/// and repeated packets at the top of `u64` can never bypass replay protection.
pub const ReplayFilter = struct {
    next: u64,
    bitmap: [window_words]u64,

    pub fn init(target: *ReplayFilter) void {
        assert(@intFromPtr(target) != 0);
        target.* = .{
            .next = 0,
            .bitmap = [_]u64{0} ** window_words,
        };
        assert(target.next == 0);
        assert(target.bitmap.len == window_words);
    }

    pub fn check(self: *const ReplayFilter, counter: u64) Error!void {
        assert(self.bitmap.len == window_words);
        // DIV-004: reject u64::MAX to prevent saturating_add(1) replay acceptance.
        if (counter == std.math.maxInt(u64)) {
            return error.NonceExhausted;
        }
        if (counter >= self.next) {
            return;
        }
        if (self.next - counter >= window_bits) {
            return error.NonceOutsideWindow;
        }
        if (self.is_set(counter)) {
            return error.NonceDuplicate;
        }
        assert(counter < self.next);
    }

    pub fn update(self: *ReplayFilter, counter: u64) void {
        assert(counter < std.math.maxInt(u64));
        if (counter >= self.next) {
            const gap = counter - self.next;
            if (gap >= window_bits) {
                @memset(&self.bitmap, 0);
            } else {
                var idx: u64 = self.next;
                var cleared: u64 = 0;
                while (idx < counter) : (idx += 1) {
                    assert(cleared < window_bits);
                    self.clear(idx);
                    cleared += 1;
                }
            }
            self.next = counter + 1;
        }
        self.set(counter);
        assert(self.is_set(counter));
    }

    fn is_set(self: *const ReplayFilter, counter: u64) bool {
        const bit_idx = counter % window_bits;
        const word_idx: usize = @intCast(bit_idx >> 6);
        const bit_shift: u6 = @intCast(bit_idx & 63);
        assert(word_idx < window_words);
        assert(bit_idx < window_bits);
        return ((self.bitmap[word_idx] >> bit_shift) & 1) == 1;
    }

    fn set(self: *ReplayFilter, counter: u64) void {
        const bit_idx = counter % window_bits;
        const word_idx: usize = @intCast(bit_idx >> 6);
        const bit_shift: u6 = @intCast(bit_idx & 63);
        assert(word_idx < window_words);
        self.bitmap[word_idx] |= (@as(u64, 1) << bit_shift);
        assert(((self.bitmap[word_idx] >> bit_shift) & 1) == 1);
    }

    fn clear(self: *ReplayFilter, counter: u64) void {
        const bit_idx = counter % window_bits;
        const word_idx: usize = @intCast(bit_idx >> 6);
        const bit_shift: u6 = @intCast(bit_idx & 63);
        assert(word_idx < window_words);
        self.bitmap[word_idx] &= ~(@as(u64, 1) << bit_shift);
        assert(((self.bitmap[word_idx] >> bit_shift) & 1) == 0);
    }
};

test "replay filter accepts sequential and out-of-order within 8192-bit window" {
    var filter: ReplayFilter = undefined;
    filter.init();

    const seq = [_]u64{ 10, 5, 15, 7, 12, 0, 8191 };
    for (seq) |counter| {
        try filter.check(counter);
        filter.update(counter);
        try std.testing.expectError(error.NonceDuplicate, filter.check(counter));
    }

    // Counter 8192 advances next to 8193, pushing counters 0 and 1 outside the window.
    try filter.check(window_bits);
    filter.update(window_bits);
    try std.testing.expectError(error.NonceOutsideWindow, filter.check(0));
    try std.testing.expectError(error.NonceOutsideWindow, filter.check(1));

    // Counter 2 (next - 8191) is still inside the window and unseen.
    try filter.check(2);
    filter.update(2);
    try std.testing.expectError(error.NonceDuplicate, filter.check(2));
}

test "DIV-004 replay filter rejects u64 max counter" {
    var filter: ReplayFilter = undefined;
    filter.init();

    const max_u64 = std.math.maxInt(u64);
    try std.testing.expectError(error.NonceExhausted, filter.check(max_u64));

    // Even near the top of u64, maxInt(u64) - 1 works once, then rejects duplicate and maxInt(u64).
    const top_valid = max_u64 - 1;
    try filter.check(top_valid);
    filter.update(top_valid);
    try std.testing.expectError(error.NonceDuplicate, filter.check(top_valid));
    try std.testing.expectError(error.NonceExhausted, filter.check(max_u64));
}
