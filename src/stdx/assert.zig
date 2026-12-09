const std = @import("std");

pub const assert = std.debug.assert;

pub fn comptime_assert(comptime condition: bool) void {
    if (!condition) {
        @compileError("comptime assertion failed");
    }
}

/// Documents a branch condition that can legitimately be either true or false.
pub fn maybe(condition: bool) void {
    _ = condition;
}
