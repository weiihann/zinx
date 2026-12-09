const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

/// TAI64 offset from Unix epoch: `2^62` (1970-01-01 00:00:00 TAI) + `37` leap seconds.
pub const tai64_unix_epoch: u64 = 37 + (@as(u64, 1) << 62);
pub const nanos_per_second: u32 = 1_000_000_000;
pub const encoded_bytes: u32 = 12;

comptime {
    comptime_assert(tai64_unix_epoch == 0x4000_0000_0000_0025);
    comptime_assert(nanos_per_second == 1_000_000_000);
    comptime_assert(encoded_bytes == 12);
}

pub const Error = error{
    NanosOverflow,
};

/// Big-endian 12-byte TAI64N timestamp matching `monad-wireauth/src/protocol/tai64.rs`.
pub const Tai64N = struct {
    seconds: u64,
    nanoseconds: u32,

    pub fn from_unix_secs(unix_secs: u64, nanoseconds: u32) Tai64N {
        assert(nanoseconds < nanos_per_second);
        const result = Tai64N{
            .seconds = unix_secs +% tai64_unix_epoch,
            .nanoseconds = nanoseconds,
        };
        assert(result.nanoseconds < nanos_per_second);
        return result;
    }

    pub fn from_clock(clock: *const stdx.Clock) Tai64N {
        assert(clock.sub_ms_ns < stdx.Clock.ns_per_ms);
        const unix_secs = @divFloor(clock.unix_ts_ms, 1_000);
        const rem_ms: u32 = @intCast(clock.unix_ts_ms - (unix_secs * 1_000));
        const nanoseconds: u32 = (rem_ms * @as(u32, @intCast(stdx.Clock.ns_per_ms))) +
            clock.sub_ms_ns;
        assert(nanoseconds < nanos_per_second);
        return from_unix_secs(unix_secs, nanoseconds);
    }

    pub fn to_bytes(self: *const Tai64N) [encoded_bytes]u8 {
        assert(self.nanoseconds < nanos_per_second);
        var out: [encoded_bytes]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.seconds, .big);
        std.mem.writeInt(u32, out[8..12], self.nanoseconds, .big);
        assert(out.len == encoded_bytes);
        return out;
    }

    pub fn from_bytes(bytes: *const [encoded_bytes]u8) Error!Tai64N {
        assert(bytes.len == encoded_bytes);
        const seconds = std.mem.readInt(u64, bytes[0..8], .big);
        const nanoseconds = std.mem.readInt(u32, bytes[8..12], .big);
        if (nanoseconds >= nanos_per_second) {
            return error.NanosOverflow;
        }
        assert(nanoseconds < nanos_per_second);
        return .{
            .seconds = seconds,
            .nanoseconds = nanoseconds,
        };
    }

    pub fn order(a: *const Tai64N, b: *const Tai64N) std.math.Order {
        assert(a.nanoseconds < nanos_per_second);
        assert(b.nanoseconds < nanos_per_second);
        const sec_ord = std.math.order(a.seconds, b.seconds);
        if (sec_ord != .eq) {
            return sec_ord;
        }
        return std.math.order(a.nanoseconds, b.nanoseconds);
    }

    pub fn is_greater_than(self: *const Tai64N, other: *const Tai64N) bool {
        assert(self.nanoseconds < nanos_per_second);
        assert(other.nanoseconds < nanos_per_second);
        return order(self, other) == .gt;
    }
};

test "tai64n big-endian roundtrip ordering and nanos bounds" {
    const ts = Tai64N.from_unix_secs(1_700_000_000, 123_456_789);
    const bytes = ts.to_bytes();
    const decoded = try Tai64N.from_bytes(&bytes);
    try std.testing.expectEqual(ts.seconds, decoded.seconds);
    try std.testing.expectEqual(ts.nanoseconds, decoded.nanoseconds);

    const a = Tai64N{ .seconds = 100, .nanoseconds = 0 };
    const b = Tai64N{ .seconds = 100, .nanoseconds = 1 };
    const c = Tai64N{ .seconds = 101, .nanoseconds = 0 };
    try std.testing.expect(b.is_greater_than(&a));
    try std.testing.expect(c.is_greater_than(&b));
    try std.testing.expect(!a.is_greater_than(&a));

    var invalid = [_]u8{0} ** 12;
    std.mem.writeInt(u32, invalid[8..12], 1_000_000_000, .big);
    try std.testing.expectError(error.NanosOverflow, Tai64N.from_bytes(&invalid));
}
