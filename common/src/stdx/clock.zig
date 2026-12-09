const std = @import("std");
const assert = @import("assert.zig").assert;

/// Injectable deterministic clock separating wall time (`unix_ts_ms`) from
/// monotonic elapsed time (`monotonic_ns`).
pub const Clock = struct {
    unix_ts_ms: u64,
    monotonic_ns: u64,
    sub_ms_ns: u32,

    pub const ns_per_ms: u64 = 1_000_000;

    pub const InitOptions = struct {
        unix_ts_ms: u64,
        monotonic_ns: u64,
    };

    pub fn init(options: InitOptions) Clock {
        assert(ns_per_ms == 1_000_000);
        const clock = Clock{
            .unix_ts_ms = options.unix_ts_ms,
            .monotonic_ns = options.monotonic_ns,
            .sub_ms_ns = 0,
        };
        assert(clock.sub_ms_ns < ns_per_ms);
        return clock;
    }

    pub fn advance_ns(self: *Clock, delta_ns: u64) void {
        assert(self.sub_ms_ns < ns_per_ms);
        assert(delta_ns <= std.math.maxInt(u64) - self.monotonic_ns);

        self.monotonic_ns += delta_ns;

        const total_sub_ns: u64 = @as(u64, self.sub_ms_ns) + delta_ns;
        const delta_ms = @divFloor(total_sub_ns, ns_per_ms);
        const remainder_ns = total_sub_ns - (delta_ms * ns_per_ms);

        assert(delta_ms <= std.math.maxInt(u64) - self.unix_ts_ms);
        self.unix_ts_ms += delta_ms;
        self.sub_ms_ns = @intCast(remainder_ns);

        assert(self.sub_ms_ns < ns_per_ms);
    }

    pub fn advance_ms(self: *Clock, delta_ms: u64) void {
        assert(delta_ms <= @divFloor(std.math.maxInt(u64), ns_per_ms));
        const delta_ns = delta_ms * ns_per_ms;
        assert(delta_ns <= std.math.maxInt(u64) - self.monotonic_ns);
        self.advance_ns(delta_ns);
    }

    /// Simulates wall-clock skew or NTP adjustments without altering monotonic time.
    pub fn set_unix_ts_ms(self: *Clock, new_unix_ts_ms: u64) void {
        assert(self.sub_ms_ns < ns_per_ms);
        self.unix_ts_ms = new_unix_ts_ms;
        self.sub_ms_ns = 0;
        assert(self.unix_ts_ms == new_unix_ts_ms);
    }

    pub fn elapsed_ns_since(self: *const Clock, start_monotonic_ns: u64) u64 {
        assert(self.monotonic_ns >= start_monotonic_ns);
        const elapsed = self.monotonic_ns - start_monotonic_ns;
        assert(elapsed <= self.monotonic_ns);
        return elapsed;
    }
};

test "clock advances monotonic and wall time accurately with skew support" {
    var clock = Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });

    clock.advance_ns(500_000);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_000), clock.unix_ts_ms);
    try std.testing.expectEqual(@as(u64, 500_000), clock.monotonic_ns);

    clock.advance_ns(750_000);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_001), clock.unix_ts_ms);
    try std.testing.expectEqual(@as(u32, 250_000), clock.sub_ms_ns);

    clock.advance_ms(10);
    try std.testing.expectEqual(@as(u64, 1_700_000_000_011), clock.unix_ts_ms);
    try std.testing.expectEqual(@as(u64, 11_250_000), clock.elapsed_ns_since(0));

    clock.set_unix_ts_ms(1_700_000_005_000);
    try std.testing.expectEqual(@as(u64, 1_700_000_005_000), clock.unix_ts_ms);
    try std.testing.expectEqual(@as(u64, 11_250_000), clock.monotonic_ns);
}
