const std = @import("std");
const stdx = @import("stdx");

pub const tables = @import("raptor/tables.zig");
pub const parameters = @import("raptor/parameters.zig");
pub const encoder = @import("raptor/encoder.zig");
pub const decoder = @import("raptor/decoder.zig");

pub const CodeParameters = parameters.CodeParameters;
pub const Triple = parameters.Triple;
pub const LtSequence = parameters.LtSequence;
pub const Encoder = encoder.Encoder;
pub const ManagedDecoder = decoder.ManagedDecoder;

pub const source_symbols_min = parameters.source_symbols_min;
pub const source_symbols_max = parameters.source_symbols_max;
pub const max_degree = parameters.max_degree;
pub const max_triples = parameters.max_triples;
pub const X_MIN = parameters.X_MIN;

const assert = stdx.assert;
const StaticAllocator = stdx.StaticAllocator;
const Prng = stdx.Prng;

fn shuffle_u32(prng: *Prng, items: []u32) void {
    assert(items.len <= 4096);
    if (items.len <= 1) return;
    var i: u32 = @intCast(items.len - 1);
    while (i > 0) : (i -= 1) {
        const j = prng.int_inclusive(u32, i);
        const tmp = items[i];
        items[i] = items[j];
        items[j] = tmp;
    }
    assert(i == 0);
}

fn verify_roundtrip_case(
    prng: *Prng,
    backing: []u8,
    payload_len: u32,
    symbol_len: u32,
    esi_base: u32,
    inject_duplicates: bool,
) !void {
    assert(symbol_len > 0);
    assert(payload_len <= 200 * 64);

    var src_buf: [200 * 64]u8 = undefined;
    const src = src_buf[0..payload_len];
    prng.fill(src);

    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    var enc: Encoder = undefined;
    try enc.init(gpa, .{ .source_data = src, .symbol_len = symbol_len });
    const k: u32 = enc.num_source_symbols();
    const total_esis: u32 = @max(k * 2 + 12, 24);
    const rx_capacity: u32 = total_esis + 16;

    var dec: ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = k,
        .encoded_symbol_capacity = rx_capacity,
        .symbol_len = symbol_len,
    });
    dec.check();

    // Seal StaticAllocator before ANY encode/decode work: proves zero dynamic allocs.
    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    var esis_buf: [512]u32 = undefined;
    assert(total_esis <= esis_buf.len);
    const esis = esis_buf[0..total_esis];
    var idx: u32 = 0;
    while (idx < total_esis) : (idx += 1) {
        esis[idx] = esi_base + idx * 3;
    }
    shuffle_u32(prng, esis);

    try feed_and_verify_decode(prng, &enc, &dec, src, esis, inject_duplicates);
}

fn feed_and_verify_decode(
    prng: *Prng,
    enc: *const Encoder,
    dec: *ManagedDecoder,
    src: []const u8,
    esis: []const u32,
    inject_duplicates: bool,
) !void {
    assert(enc.symbol_len == dec.symbol_length());
    assert(enc.symbol_len <= 64);

    var sym_buf: [64]u8 = undefined;
    const sym_slice = sym_buf[0..enc.symbol_len];

    // Drop the first few shuffled packets to exercise packet loss.
    const drop_count: u32 = @min(@as(u32, 3), @as(u32, @intCast(esis.len / 4)));
    var i: u32 = drop_count;
    const limit: u32 = @intCast(esis.len);
    while (i < limit) : (i += 1) {
        // Fill with non-zero poison to verify encode_symbol zeroes dst (no buffer bleed).
        @memset(sym_slice, 0xaa);
        try enc.encode_symbol(sym_slice, esis[i]);
        try dec.received_encoded_symbol(sym_slice, esis[i]);

        if (inject_duplicates and prng.int_inclusive(u8, 7) == 0) {
            try dec.received_encoded_symbol(sym_slice, esis[i]);
        }

        if (dec.try_decode()) {
            break;
        }
    }

    dec.check();
    try std.testing.expect(dec.decoding_done());

    var out_buf: [200 * 64 + 64]u8 = undefined;
    const written = dec.reconstruct_source_data(&out_buf) orelse {
        return error.TestUnexpectedResult;
    };
    const expected_padded: u32 = @as(u32, enc.num_source_symbols()) * enc.symbol_len;
    try std.testing.expectEqual(expected_padded, written);
    try std.testing.expectEqualSlices(u8, src, out_buf[0..src.len]);

    // Verify trailing padding bytes beyond payload_len are zero.
    var pad_idx: usize = src.len;
    while (pad_idx < written) : (pad_idx += 1) {
        try std.testing.expectEqual(@as(u8, 0), out_buf[pad_idx]);
    }
}

test "code parameters match RFC 5053 and monad-raptor MATCH-001" {
    const Case = struct {
        k: u16,
        s: u16,
        h: u8,
        l: u16,
        l_prime: u16,
        j_k: u16,
    };

    const cases = [_]Case{
        .{ .k = 1, .s = 5, .h = 5, .l = 11, .l_prime = 11, .j_k = 1072 },
        .{ .k = 2, .s = 5, .h = 5, .l = 12, .l_prime = 13, .j_k = 2062 },
        .{ .k = 3, .s = 5, .h = 5, .l = 13, .l_prime = 13, .j_k = 57975 },
        .{ .k = 4, .s = 5, .h = 5, .l = 14, .l_prime = 17, .j_k = 18 },
        .{ .k = 10, .s = 7, .h = 6, .l = 23, .l_prime = 23, .j_k = 20 },
        .{ .k = 100, .s = 17, .h = 9, .l = 126, .l_prime = 127, .j_k = 21 },
        .{ .k = 1024, .s = 59, .h = 13, .l = 1096, .l_prime = 1097, .j_k = 213 },
        .{ .k = 8192, .s = 211, .h = 16, .l = 8419, .l_prime = 8419, .j_k = 2665 },
    };

    for (cases) |c| {
        const p = try CodeParameters.init(c.k);
        try std.testing.expectEqual(c.k, p.num_source_symbols);
        try std.testing.expectEqual(c.s, p.num_ldpc_symbols);
        try std.testing.expectEqual(c.h, p.num_half_symbols);
        try std.testing.expectEqual(c.l, p.num_intermediate_symbols);
        try std.testing.expectEqual(c.l_prime, p.num_intermediate_symbols_prime);
        try std.testing.expectEqual(c.j_k, p.systematic_index);
    }

    // Exhaustively validate CodeParameters across the full RFC 5053 range 1..=8192.
    var k: u32 = source_symbols_min;
    while (k <= source_symbols_max) : (k += 1) {
        const p = try CodeParameters.init(k);
        try std.testing.expectEqual(@as(u16, @intCast(k)), p.num_source_symbols);
        try std.testing.expect(p.num_intermediate_symbols_prime >= p.num_intermediate_symbols);
    }

    try std.testing.expectError(error.InvalidSourceSymbolCount, CodeParameters.init(0));
    try std.testing.expectError(error.InvalidSourceSymbolCount, CodeParameters.init(8193));
}

test "encoder produces bit-exact MATCH-001 wire vectors and clears dst" {
    var backing: [64 * 1024]u8 align(16) = undefined;
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    const Vector = struct {
        src: []const u8,
        esis: [5]u32,
        expected: [5][4]u8,
    };

    const vectors = [_]Vector{
        .{
            .src = &[_]u8{ 0x11, 0x22, 0x33, 0x44 },
            .esis = .{ 0, 1, 7, 1000, 65520 },
            .expected = .{
                .{ 17, 34, 51, 68 },
                .{ 17, 34, 51, 68 },
                .{ 17, 34, 51, 68 },
                .{ 0, 0, 0, 0 },
                .{ 0, 0, 0, 0 },
            },
        },
        .{
            .src = &[_]u8{ 1, 2, 3, 4, 5, 6, 7 },
            .esis = .{ 0, 1, 7, 1000, 65520 },
            .expected = .{
                .{ 4, 4, 4, 4 },
                .{ 5, 6, 7, 0 },
                .{ 4, 4, 4, 4 },
                .{ 1, 2, 3, 4 },
                .{ 5, 6, 7, 0 },
            },
        },
        .{
            .src = &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 },
            .esis = .{ 0, 1, 7, 1000, 65520 },
            .expected = .{
                .{ 5, 6, 7, 8 },
                .{ 12, 12, 12, 4 },
                .{ 4, 4, 4, 12 },
                .{ 9, 10, 11, 12 },
                .{ 13, 14, 15, 0 },
            },
        },
        .{
            .src = &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 },
            .esis = .{ 0, 1, 7, 1000, 65520 },
            .expected = .{
                .{ 1, 2, 3, 4 },
                .{ 12, 12, 12, 4 },
                .{ 1, 2, 3, 20 },
                .{ 4, 4, 4, 28 },
                .{ 9, 10, 11, 28 },
            },
        },
    };

    var encoders: [vectors.len]Encoder = undefined;
    for (vectors, 0..) |vec, idx| {
        try encoders[idx].init(gpa, .{ .source_data = vec.src, .symbol_len = 4 });
    }
    static_alloc.seal();

    var dst: [4]u8 = undefined;
    for (vectors, 0..) |vec, idx| {
        for (vec.esis, vec.expected) |esi, exp| {
            @memset(&dst, 0xff);
            try encoders[idx].encode_symbol(&dst, esi);
            try std.testing.expectEqualSlices(u8, &exp, &dst);
        }
    }
}

test "roundtrip encode decode under sealed StaticAllocator with loss and duplicates" {
    const backing = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(backing);

    var prng = Prng.from_seed(0x524150544f523130);

    // K = 1 (empty payload and exact), 2, 3, 4, 10, 50, 200; exact & non-multiple lengths;
    // low ESIs, high ESIs near 65520, packet drops, and duplicate ESIs.
    try verify_roundtrip_case(&prng, backing, 0, 16, 0, true);
    try verify_roundtrip_case(&prng, backing, 16, 16, 0, true);
    try verify_roundtrip_case(&prng, backing, 23, 16, 100, true);
    try verify_roundtrip_case(&prng, backing, 41, 16, 5000, true);
    try verify_roundtrip_case(&prng, backing, 64, 16, 65451, true);
    try verify_roundtrip_case(&prng, backing, 155, 16, 20000, true);
    try verify_roundtrip_case(&prng, backing, 50 * 24 - 7, 24, 30000, true);
    try verify_roundtrip_case(&prng, backing, 200 * 32 - 13, 32, 40000, true);

    // Also verify too-small output buffer returns null after successful decode.
    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();
    const tiny_src = [_]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
    var enc: Encoder = undefined;
    try enc.init(gpa, .{ .source_data = &tiny_src, .symbol_len = 4 });
    var dec: ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = 2,
        .encoded_symbol_capacity = 10,
        .symbol_len = 4,
    });
    static_alloc.seal();

    var sym: [4]u8 = undefined;
    var esi: u32 = 65511;
    while (esi <= 65520) : (esi += 1) {
        try enc.encode_symbol(&sym, esi);
        try dec.received_encoded_symbol(&sym, esi);
        if (dec.try_decode()) break;
    }
    try std.testing.expect(dec.decoding_done());
    var short_out: [7]u8 = undefined;
    try std.testing.expectEqual(@as(?u32, null), dec.reconstruct_source_data(&short_out));
    var exact_out: [8]u8 = undefined;
    try std.testing.expectEqual(@as(?u32, 8), dec.reconstruct_source_data(&exact_out));
    try std.testing.expectEqualSlices(u8, &tiny_src, &exact_out);
}

test "adversarial negative space: bounds, dependent symbols, insufficient symbols" {
    const backing = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(backing);

    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const src = [_]u8{ 0xde, 0xad, 0xbe, 0xef } ** 10;
    var enc: Encoder = undefined;
    try enc.init(gpa, .{ .source_data = &src, .symbol_len = 4 });

    var dec: ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = 10,
        .encoded_symbol_capacity = 12,
        .symbol_len = 4,
    });
    static_alloc.seal();

    var sym: [4]u8 = undefined;
    var bad_sym: [5]u8 = undefined;

    // DIV-012: reject ESI >= 65521 cleanly without panic.
    try std.testing.expectError(error.InvalidEncodingSymbolId, enc.encode_symbol(&sym, 65521));
    try std.testing.expectError(error.InvalidEncodingSymbolId, enc.encode_symbol(&sym, 70000));
    try std.testing.expectError(
        error.InvalidEncodingSymbolId,
        dec.received_encoded_symbol(&sym, 65521),
    );

    // Mismatched symbol length cleanly rejected on both encoder and decoder.
    try std.testing.expectError(error.InvalidSymbolLength, enc.encode_symbol(&bad_sym, 0));
    try std.testing.expectError(
        error.InvalidSymbolLength,
        dec.received_encoded_symbol(&bad_sym, 0),
    );

    // Feed 12 copies of the exact same linearly dependent symbol (ESI=0):
    // must terminate safely without decoding and hit CapacityExceeded on the 13th.
    try enc.encode_symbol(&sym, 0);
    var dup: u32 = 0;
    while (dup < 12) : (dup += 1) {
        try dec.received_encoded_symbol(&sym, 0);
        try std.testing.expect(!dec.try_decode());
        try std.testing.expect(!dec.try_decode_with_threshold(10));
    }
    dec.check();
    try std.testing.expect(!dec.decoding_done());

    var out: [40]u8 = undefined;
    try std.testing.expectEqual(@as(?u32, null), dec.reconstruct_source_data(&out));

    // Capacity overflow cleanly rejected without mutating decoder state.
    try std.testing.expectError(error.CapacityExceeded, dec.received_encoded_symbol(&sym, 1));
    dec.check();
}

test "adversarial insufficient distinct symbols and capacity limits" {
    const backing = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(backing);

    var static_alloc: StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    // Reject invalid decoder init options cleanly.
    var bad_dec: ManagedDecoder = undefined;
    try std.testing.expectError(
        error.InvalidSourceSymbolCount,
        bad_dec.init(gpa, .{
            .num_source_symbols = 0,
            .encoded_symbol_capacity = 4,
            .symbol_len = 4,
        }),
    );
    try std.testing.expectError(
        error.InvalidSourceSymbolCount,
        bad_dec.init(gpa, .{
            .num_source_symbols = 8193,
            .encoded_symbol_capacity = 4,
            .symbol_len = 4,
        }),
    );
    try std.testing.expectError(
        error.InvalidSymbolLength,
        bad_dec.init(gpa, .{
            .num_source_symbols = 4,
            .encoded_symbol_capacity = 4,
            .symbol_len = 0,
        }),
    );
    try std.testing.expectError(
        error.CapacityExceeded,
        bad_dec.init(gpa, .{
            .num_source_symbols = 4,
            .encoded_symbol_capacity = 65530,
            .symbol_len = 4,
        }),
    );

    // Zero receive capacity initializes cleanly and rejects the first received symbol.
    var zero_cap_dec: ManagedDecoder = undefined;
    try zero_cap_dec.init(gpa, .{
        .num_source_symbols = 4,
        .encoded_symbol_capacity = 0,
        .symbol_len = 4,
    });

    // K = 10 with 8 distinct symbols repeated (rank-deficient): exercises Gaussian elimination
    // and must terminate safely with false.
    const src = [_]u8{ 1, 2, 3, 4 } ** 10;
    var enc: Encoder = undefined;
    try enc.init(gpa, .{ .source_data = &src, .symbol_len = 4 });

    var dec: ManagedDecoder = undefined;
    try dec.init(gpa, .{
        .num_source_symbols = 10,
        .encoded_symbol_capacity = 24,
        .symbol_len = 4,
    });
    static_alloc.seal();

    var sym: [4]u8 = undefined;
    try enc.encode_symbol(&sym, 0);
    try std.testing.expectError(
        error.CapacityExceeded,
        zero_cap_dec.received_encoded_symbol(&sym, 0),
    );

    var round: u32 = 0;
    while (round < 2) : (round += 1) {
        var esi: u32 = 0;
        while (esi < 8) : (esi += 1) {
            try enc.encode_symbol(&sym, esi);
            try dec.received_encoded_symbol(&sym, esi);
        }
    }
    try std.testing.expect(!dec.try_decode());
    try std.testing.expect(!dec.try_decode_with_threshold(10));
    dec.check();
}

test "low-overhead inactivation and Gaussian elimination roundtrip" {
    const backing = try std.testing.allocator.alloc(u8, 2 * 1024 * 1024);
    defer std.testing.allocator.free(backing);

    var prng = Prng.from_seed(0x123456789abcdef0);
    const k_cases = [_]u32{ 50, 200 };

    for (k_cases) |k| {
        const sym_len: u32 = 16;
        var src_buf: [200 * 16]u8 = undefined;
        const src = src_buf[0 .. k * sym_len];
        prng.fill(src);

        var static_alloc: StaticAllocator = undefined;
        static_alloc.init(backing);
        const gpa = static_alloc.allocator();

        var enc: Encoder = undefined;
        try enc.init(gpa, .{ .source_data = src, .symbol_len = sym_len });

        const overhead: u32 = 12;
        var dec: ManagedDecoder = undefined;
        try dec.init(gpa, .{
            .num_source_symbols = k,
            .encoded_symbol_capacity = k + overhead,
            .symbol_len = sym_len,
        });
        static_alloc.seal();

        var sym: [sym_len]u8 = undefined;
        var i: u32 = 0;
        while (i < k + overhead) : (i += 1) {
            const esi: u32 = 1000 + i * 7;
            try enc.encode_symbol(&sym, esi);
            try dec.received_encoded_symbol(&sym, esi);
        }

        try std.testing.expect(dec.try_decode_with_threshold(k));
        dec.check();

        var out: [200 * 16]u8 = undefined;
        const written = dec.reconstruct_source_data(out[0..src.len]) orelse {
            return error.TestUnexpectedResult;
        };
        try std.testing.expectEqual(@as(u32, @intCast(src.len)), written);
        try std.testing.expectEqualSlices(u8, src, out[0..src.len]);
    }
}
