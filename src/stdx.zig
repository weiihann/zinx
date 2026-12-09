pub const assert_mod = @import("stdx/assert.zig");
pub const assert = assert_mod.assert;
pub const comptime_assert = assert_mod.comptime_assert;
pub const maybe = assert_mod.maybe;

pub const StaticAllocator = @import("stdx/static_allocator.zig").StaticAllocator;
pub const Clock = @import("stdx/clock.zig").Clock;
pub const Prng = @import("stdx/prng.zig").Prng;
pub const Ratio = @import("stdx/prng.zig").Ratio;

test {
    _ = @import("stdx/assert.zig");
    _ = @import("stdx/static_allocator.zig");
    _ = @import("stdx/clock.zig");
    _ = @import("stdx/prng.zig");
}
