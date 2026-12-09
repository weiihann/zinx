const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;

/// Parsed deterministic CLI options shared by fuzzers and the simulator.
pub const FuzzArgs = struct {
    seed: u64,
    events_max: u64,
    ticks_max: u64,
    target_name: []const u8,

    pub const Defaults = struct {
        seed: u64,
        events_max: u64,
        ticks_max: u64,
        target_name: []const u8,
    };

    pub const ParseError = error{
        InvalidArgument,
        InvalidNumber,
        EmptyTarget,
    };

    pub fn parse(argv: []const []const u8, defaults: Defaults) ParseError!FuzzArgs {
        assert(defaults.events_max > 0);
        assert(defaults.ticks_max > 0);

        var result = FuzzArgs{
            .seed = defaults.seed,
            .events_max = defaults.events_max,
            .ticks_max = defaults.ticks_max,
            .target_name = defaults.target_name,
        };

        const args_max: u32 = 64;
        assert(argv.len <= args_max);

        for (argv) |arg| {
            if (std.mem.startsWith(u8, arg, "--seed=")) {
                result.seed = parse_u64(arg["--seed=".len..]) orelse return error.InvalidNumber;
            } else if (std.mem.startsWith(u8, arg, "--events-max=")) {
                result.events_max = parse_u64(arg["--events-max=".len..]) orelse {
                    return error.InvalidNumber;
                };
            } else if (std.mem.startsWith(u8, arg, "--ticks-max=")) {
                result.ticks_max = parse_u64(arg["--ticks-max=".len..]) orelse {
                    return error.InvalidNumber;
                };
            } else if (std.mem.startsWith(u8, arg, "--target=")) {
                const name = arg["--target=".len..];
                if (name.len == 0) return error.EmptyTarget;
                result.target_name = name;
            } else {
                return error.InvalidArgument;
            }
        }

        if (result.events_max == 0 or result.ticks_max == 0) return error.InvalidNumber;
        assert(result.events_max > 0);
        assert(result.ticks_max > 0);
        return result;
    }

    fn parse_u64(text: []const u8) ?u64 {
        assert(text.len <= 64);
        if (text.len == 0) return null;
        const parsed = std.fmt.parseInt(u64, text, 0) catch return null;
        assert(parsed <= std.math.maxInt(u64));
        return parsed;
    }
};

test "fuzz args parses seed, bounds, and target explicitly" {
    const argv: []const []const u8 = &.{
        "--seed=0xdeadbeef",
        "--events-max=5000",
        "--ticks-max=250",
        "--target=smoke",
    };
    const parsed = try FuzzArgs.parse(argv, .{
        .seed = 1,
        .events_max = 100,
        .ticks_max = 100,
        .target_name = "default",
    });

    try std.testing.expectEqual(@as(u64, 0xdeadbeef), parsed.seed);
    try std.testing.expectEqual(@as(u64, 5000), parsed.events_max);
    try std.testing.expectEqual(@as(u64, 250), parsed.ticks_max);
    try std.testing.expectEqualStrings("smoke", parsed.target_name);
}
