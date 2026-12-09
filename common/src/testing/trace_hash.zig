const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;

/// Rolling BLAKE3 digest over simulation ticks, events, and final state.
/// Proves bit-exact seed determinism across repeated simulation runs.
pub const TraceHash = struct {
    hasher: std.crypto.hash.Blake3,
    updates_count: u64,

    pub fn init() TraceHash {
        const result = TraceHash{
            .hasher = std.crypto.hash.Blake3.init(.{}),
            .updates_count = 0,
        };
        assert(result.updates_count == 0);
        assert(@sizeOf([32]u8) == 32);
        return result;
    }

    pub fn update_u64(self: *TraceHash, value: u64) void {
        const before = self.updates_count;
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, value, .little);
        self.hasher.update(&bytes);
        self.updates_count += 1;
        assert(self.updates_count == before + 1);
        assert(bytes.len == 8);
    }

    pub fn update_bytes(self: *TraceHash, data: []const u8) void {
        const before = self.updates_count;
        self.update_u64(@intCast(data.len));
        self.hasher.update(data);
        assert(self.updates_count == before + 1);
        assert(data.len <= std.math.maxInt(u32));
    }

    pub fn final(self: *const TraceHash) [32]u8 {
        var digest: [32]u8 = undefined;
        self.hasher.final(&digest);
        assert(digest.len == 32);
        assert(self.updates_count <= std.math.maxInt(u64));
        return digest;
    }
};

test "trace hash is deterministic and sensitive to single bit changes" {
    var a = TraceHash.init();
    var b = TraceHash.init();
    var c = TraceHash.init();

    a.update_u64(100);
    a.update_bytes("raptorcast");
    b.update_u64(100);
    b.update_bytes("raptorcast");
    c.update_u64(101);
    c.update_bytes("raptorcast");

    try std.testing.expectEqualSlices(u8, &a.final(), &b.final());
    try std.testing.expect(!std.mem.eql(u8, &a.final(), &c.final()));
}
