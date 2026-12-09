const std = @import("std");
const assert = std.debug.assert;

fn comptime_assert(comptime condition: bool) void {
    if (!condition) {
        @compileError("comptime assertion failed");
    }
}

const Blake3 = std.crypto.hash.Blake3;

/// Domain separation prefixes matching `monad-crypto/src/signing_domain.rs`.
/// Each prefix starts with a single RLP length byte `< 128` equal to `prefix.len - 1`
/// and terminates with `\n`.
pub const SigningDomain = enum(u8) {
    consensus_message,
    tip,
    vote,
    timeout,
    no_endorsement,
    round_signature,
    name_record,
    raptorcast_app_message,
    raptorcast_chunk,

    pub const prefix_consensus_message = "\x1Amonad/consensus-message/1\n";
    pub const prefix_tip = "\x0Cmonad/tip/1\n";
    pub const prefix_vote = "\x0Dmonad/vote/1\n";
    pub const prefix_timeout = "\x10monad/timeout/1\n";
    pub const prefix_no_endorsement = "\x17monad/no-endorsement/1\n";
    pub const prefix_round_signature = "\x18monad/round-signature/1\n";
    pub const prefix_name_record = "\x14monad/name-record/1\n";
    pub const prefix_raptorcast_app_message = "\x1Fmonad/raptorcast-app-message/1\n";
    pub const prefix_raptorcast_chunk = "\x19monad/raptorcast-chunk/1\n";

    comptime {
        validate_prefix(prefix_consensus_message);
        validate_prefix(prefix_tip);
        validate_prefix(prefix_vote);
        validate_prefix(prefix_timeout);
        validate_prefix(prefix_no_endorsement);
        validate_prefix(prefix_round_signature);
        validate_prefix(prefix_name_record);
        validate_prefix(prefix_raptorcast_app_message);
        validate_prefix(prefix_raptorcast_chunk);
    }

    pub fn prefix(self: SigningDomain) []const u8 {
        const result: []const u8 = switch (self) {
            .consensus_message => prefix_consensus_message,
            .tip => prefix_tip,
            .vote => prefix_vote,
            .timeout => prefix_timeout,
            .no_endorsement => prefix_no_endorsement,
            .round_signature => prefix_round_signature,
            .name_record => prefix_name_record,
            .raptorcast_app_message => prefix_raptorcast_app_message,
            .raptorcast_chunk => prefix_raptorcast_chunk,
        };
        assert(result.len >= 2);
        assert(result[0] == result.len - 1);
        assert(result[result.len - 1] == '\n');
        return result;
    }

    /// Computes `BLAKE3(domain_prefix || message)`.
    pub fn digest(self: SigningDomain, message: []const u8) [32]u8 {
        const domain_prefix = self.prefix();
        assert(domain_prefix.len > 0);

        var hasher = Blake3.init(.{ .key = null });
        hasher.update(domain_prefix);
        hasher.update(message);

        var out: [32]u8 = undefined;
        hasher.final(&out);
        assert(out.len == Blake3.digest_length);
        return out;
    }
};

fn validate_prefix(comptime bytes: []const u8) void {
    comptime_assert(bytes.len >= 2);
    comptime_assert(bytes[0] < 128);
    comptime_assert(bytes[0] == bytes.len - 1);
    comptime_assert(bytes[bytes.len - 1] == '\n');
}

test "signing domain prefixes match monad-crypto specification" {
    try std.testing.expectEqualStrings(
        "\x19monad/raptorcast-chunk/1\n",
        SigningDomain.raptorcast_chunk.prefix(),
    );
    try std.testing.expectEqualStrings(
        "\x1Fmonad/raptorcast-app-message/1\n",
        SigningDomain.raptorcast_app_message.prefix(),
    );
    try std.testing.expectEqualStrings(
        "\x14monad/name-record/1\n",
        SigningDomain.name_record.prefix(),
    );

    const d1 = SigningDomain.raptorcast_chunk.digest("payload");
    const d2 = SigningDomain.raptorcast_app_message.digest("payload");
    try std.testing.expect(!std.mem.eql(u8, &d1, &d2));
}
