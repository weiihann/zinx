const std = @import("std");
const stdx = @import("stdx");
const parameters = @import("parameters.zig");

const assert = stdx.assert;
const CodeParameters = parameters.CodeParameters;

pub const Error = error{
    InvalidSymbolLength,
    InvalidSourceSymbolCount,
    InvalidEncodingSymbolId,
    OutOfMemory,
};

pub const InitOptions = struct {
    source_data: []const u8,
    symbol_len: u32,
};

/// Non-systematic RFC 5053 R10 encoder matching Monad's wire format (`MATCH-001`).
/// Allocates all derived symbol storage upfront; zero dynamic allocations after `init`.
pub const Encoder = struct {
    source_data: []const u8,
    symbol_len: u32,
    params: CodeParameters,
    num_full_source_symbols: u16,
    derived_data: []u8,

    pub fn init(
        target: *Encoder,
        gpa: std.mem.Allocator,
        options: InitOptions,
    ) Error!void {
        assert(@intFromPtr(target) != 0);
        if (options.symbol_len == 0) {
            return error.InvalidSymbolLength;
        }

        const sym_len_u64: u64 = options.symbol_len;
        const src_len_u64: u64 = @intCast(options.source_data.len);
        const num_full_u64: u64 = @divFloor(src_len_u64, sym_len_u64);
        const tail_bytes: u64 = src_len_u64 % sym_len_u64;
        const raw_source_count: u64 = num_full_u64 + @as(u64, if (tail_bytes != 0) 1 else 0);
        const num_source_u64: u64 = @max(raw_source_count, parameters.source_symbols_min);

        if (num_source_u64 > parameters.source_symbols_max) {
            return error.InvalidSourceSymbolCount;
        }

        const params = try CodeParameters.init(@intCast(num_source_u64));
        const num_full: u16 = @intCast(num_full_u64);
        assert(num_full <= params.num_source_symbols);

        const derived_count: u16 = params.num_intermediate_symbols - num_full;
        const derived_bytes_u64 = std.math.mul(u64, derived_count, sym_len_u64) catch {
            return error.OutOfMemory;
        };
        const derived_bytes: usize = std.math.cast(usize, derived_bytes_u64) orelse {
            return error.OutOfMemory;
        };

        const derived_data = try gpa.alloc(u8, derived_bytes);
        @memset(derived_data, 0);

        if (tail_bytes != 0) {
            const tail_start: usize = @intCast(num_full_u64 * sym_len_u64);
            const tail_len: usize = @intCast(tail_bytes);
            @memcpy(derived_data[0..tail_len], options.source_data[tail_start..]);
        }

        target.* = .{
            .source_data = options.source_data,
            .symbol_len = options.symbol_len,
            .params = params,
            .num_full_source_symbols = num_full,
            .derived_data = derived_data,
        };

        target.params.g_ldpc(target, xor_ldpc_element);
        target.params.g_half(target, xor_half_element);

        assert(target.num_full_source_symbols <= target.params.num_source_symbols);
        assert(target.derived_data.len == derived_bytes);
    }

    pub fn num_source_symbols(self: *const Encoder) u16 {
        assert(self.params.num_source_symbols >= parameters.source_symbols_min);
        assert(self.params.num_source_symbols <= parameters.source_symbols_max);
        return self.params.num_source_symbols;
    }

    pub fn code_parameters(self: *const Encoder) *const CodeParameters {
        assert(self.symbol_len > 0);
        assert(self.params.num_source_symbols >= parameters.source_symbols_min);
        return &self.params;
    }

    /// Encode symbol for `encoding_symbol_id` into `dst`.
    /// Overwrites all bytes of `dst` via fused multi-source SIMD XOR and rejects `esi >= 65521`.
    pub fn encode_symbol(
        self: *const Encoder,
        dst: []u8,
        encoding_symbol_id: u32,
    ) Error!void {
        if (dst.len != self.symbol_len) {
            return error.InvalidSymbolLength;
        }
        const seq = try self.params.lt_sequence(encoding_symbol_id);
        assert(seq.len >= 1);
        assert(seq.len <= parameters.max_degree);

        var srcs: [parameters.max_degree][*]const u8 = undefined;
        const ids = seq.slice();
        var i: usize = 0;
        while (i < ids.len) : (i += 1) {
            srcs[i] = self.intermediate_symbol(ids[i]).ptr;
        }
        xor_many_into(dst, srcs[0..ids.len]);
    }

    pub fn intermediate_symbol(self: *const Encoder, index: u16) []const u8 {
        assert(index < self.params.num_intermediate_symbols);
        const sym_len: usize = @intCast(self.symbol_len);
        if (index < self.num_full_source_symbols) {
            const start: usize = @as(usize, index) * sym_len;
            assert(start + sym_len <= self.source_data.len);
            return self.source_data[start .. start + sym_len];
        } else {
            const derived_index: usize = @as(usize, index - self.num_full_source_symbols);
            const start: usize = derived_index * sym_len;
            assert(start + sym_len <= self.derived_data.len);
            return self.derived_data[start .. start + sym_len];
        }
    }

    fn derived_symbol_mut(self: *Encoder, intermediate_index: u16) []u8 {
        assert(intermediate_index >= self.num_full_source_symbols);
        assert(intermediate_index < self.params.num_intermediate_symbols);
        const sym_len: usize = @intCast(self.symbol_len);
        const derived_index: usize = @as(usize, intermediate_index - self.num_full_source_symbols);
        const start: usize = derived_index * sym_len;
        assert(start + sym_len <= self.derived_data.len);
        return self.derived_data[start .. start + sym_len];
    }

    fn xor_ldpc_element(self: *Encoder, ldpc_row: u16, source_col: u16) void {
        assert(ldpc_row < self.params.num_ldpc_symbols);
        assert(source_col < self.params.num_source_symbols);
        const dst_index: u16 = self.params.num_source_symbols + ldpc_row;
        const dst = self.derived_symbol_mut(dst_index);
        const src = self.intermediate_symbol(source_col);
        xor_slice(dst, src);
    }

    fn xor_half_element(self: *Encoder, half_row: u16, source_or_ldpc_col: u16) void {
        assert(half_row < self.params.num_half_symbols);
        assert(source_or_ldpc_col < self.params.num_source_symbols + self.params.num_ldpc_symbols);
        const dst_index: u16 =
            self.params.num_source_symbols + self.params.num_ldpc_symbols + half_row;
        const dst = self.derived_symbol_mut(dst_index);
        const src = self.intermediate_symbol(source_or_ldpc_col);
        xor_slice(dst, src);
    }
};

/// XOR `src` into `dst` in place using 64-bit word chunks with scalar tail handling.
pub fn xor_slice_scalar(dst: []u8, src: []const u8) void {
    assert(dst.len == src.len);
    assert(dst.len == 0 or
        (@intFromPtr(dst.ptr) + dst.len <= @intFromPtr(src.ptr)) or
        (@intFromPtr(src.ptr) + src.len <= @intFromPtr(dst.ptr)));

    const len: usize = dst.len;
    var offset: usize = 0;
    while (len - offset >= 8) : (offset += 8) {
        const dst_word: *align(1) u64 = @ptrCast(dst.ptr + offset);
        const src_word: *align(1) const u64 = @ptrCast(src.ptr + offset);
        dst_word.* ^= src_word.*;
    }
    while (offset < len) : (offset += 1) {
        dst[offset] ^= src[offset];
    }
    assert(offset == len);
}

/// Fused multi-source SIMD XOR: writes `srcs[0] ^ srcs[1] ^ ...` into `dst` in one pass.
fn xor_many_into(dst: []u8, srcs: []const [*]const u8) void {
    assert(srcs.len >= 1);
    assert(srcs.len <= parameters.max_degree);
    const Vec64 = @Vector(64, u8);
    const Vec32 = @Vector(32, u8);
    const len: usize = dst.len;
    var offset: usize = 0;

    while (len - offset >= 64) : (offset += 64) {
        var acc: Vec64 = @as(*align(1) const Vec64, @ptrCast(srcs[0] + offset)).*;
        var s: usize = 1;
        while (s < srcs.len) : (s += 1) {
            acc ^= @as(*align(1) const Vec64, @ptrCast(srcs[s] + offset)).*;
        }
        @as(*align(1) Vec64, @ptrCast(dst.ptr + offset)).* = acc;
    }
    if (len - offset >= 32) {
        var acc: Vec32 = @as(*align(1) const Vec32, @ptrCast(srcs[0] + offset)).*;
        var s: usize = 1;
        while (s < srcs.len) : (s += 1) {
            acc ^= @as(*align(1) const Vec32, @ptrCast(srcs[s] + offset)).*;
        }
        @as(*align(1) Vec32, @ptrCast(dst.ptr + offset)).* = acc;
        offset += 32;
    }
    while (len - offset >= 8) : (offset += 8) {
        var acc: u64 = @as(*align(1) const u64, @ptrCast(srcs[0] + offset)).*;
        var s: usize = 1;
        while (s < srcs.len) : (s += 1) {
            acc ^= @as(*align(1) const u64, @ptrCast(srcs[s] + offset)).*;
        }
        @as(*align(1) u64, @ptrCast(dst.ptr + offset)).* = acc;
    }
    while (offset < len) : (offset += 1) {
        var acc: u8 = srcs[0][offset];
        var s: usize = 1;
        while (s < srcs.len) : (s += 1) {
            acc ^= srcs[s][offset];
        }
        dst[offset] = acc;
    }
    assert(offset == len);
}

/// XOR `src` into `dst` in place using explicit `@Vector` SIMD lanes with scalar tail handling.
pub fn xor_slice(dst: []u8, src: []const u8) void {
    assert(dst.len == src.len);
    assert(dst.len == 0 or
        (@intFromPtr(dst.ptr) + dst.len <= @intFromPtr(src.ptr)) or
        (@intFromPtr(src.ptr) + src.len <= @intFromPtr(dst.ptr)));

    const Vec64 = @Vector(64, u8);
    const Vec32 = @Vector(32, u8);
    const Vec16 = @Vector(16, u8);

    const len: usize = dst.len;
    var offset: usize = 0;
    while (len - offset >= 128) : (offset += 128) {
        const d0: *align(1) Vec64 = @ptrCast(dst.ptr + offset);
        const s0: *align(1) const Vec64 = @ptrCast(src.ptr + offset);
        const d1: *align(1) Vec64 = @ptrCast(dst.ptr + offset + 64);
        const s1: *align(1) const Vec64 = @ptrCast(src.ptr + offset + 64);
        d0.* ^= s0.*;
        d1.* ^= s1.*;
    }
    if (len - offset >= 64) {
        const dst_vec: *align(1) Vec64 = @ptrCast(dst.ptr + offset);
        const src_vec: *align(1) const Vec64 = @ptrCast(src.ptr + offset);
        dst_vec.* ^= src_vec.*;
        offset += 64;
    }
    if (len - offset >= 32) {
        const dst_vec: *align(1) Vec32 = @ptrCast(dst.ptr + offset);
        const src_vec: *align(1) const Vec32 = @ptrCast(src.ptr + offset);
        dst_vec.* ^= src_vec.*;
        offset += 32;
    }
    if (len - offset >= 16) {
        const dst_vec: *align(1) Vec16 = @ptrCast(dst.ptr + offset);
        const src_vec: *align(1) const Vec16 = @ptrCast(src.ptr + offset);
        dst_vec.* ^= src_vec.*;
        offset += 16;
    }
    while (len - offset >= 8) : (offset += 8) {
        const dst_word: *align(1) u64 = @ptrCast(dst.ptr + offset);
        const src_word: *align(1) const u64 = @ptrCast(src.ptr + offset);
        dst_word.* ^= src_word.*;
    }
    while (offset < len) : (offset += 1) {
        dst[offset] ^= src[offset];
    }
    assert(offset == len);
}

fn verify_xor_parity_case(
    prng: *stdx.Prng,
    len: u32,
    dst_offset: u32,
    src_offset: u32,
) !void {
    assert(len <= 2051);
    assert(dst_offset < 32);
    assert(src_offset < 32);

    const buf_cap: usize = 2051 + 64;
    var dst_orig: [buf_cap]u8 align(32) = undefined;
    var dst_simd: [buf_cap]u8 align(32) = undefined;
    var dst_scalar: [buf_cap]u8 align(32) = undefined;
    var src_buf: [buf_cap]u8 align(32) = undefined;

    prng.fill(&dst_orig);
    @memcpy(&dst_simd, &dst_orig);
    @memcpy(&dst_scalar, &dst_orig);
    prng.fill(&src_buf);

    const dst_start: usize = @intCast(dst_offset);
    const dst_end: usize = dst_start + @as(usize, @intCast(len));
    const src_start: usize = @intCast(src_offset);
    const src_end: usize = src_start + @as(usize, @intCast(len));

    xor_slice(dst_simd[dst_start..dst_end], src_buf[src_start..src_end]);
    xor_slice_scalar(dst_scalar[dst_start..dst_end], src_buf[src_start..src_end]);

    try std.testing.expectEqualSlices(u8, &dst_scalar, &dst_simd);
    try std.testing.expectEqualSlices(u8, dst_orig[0..dst_start], dst_simd[0..dst_start]);
    try std.testing.expectEqualSlices(u8, dst_orig[dst_end..], dst_simd[dst_end..]);
    try std.testing.expectEqualSlices(u8, dst_orig[0..dst_start], dst_scalar[0..dst_start]);
    try std.testing.expectEqualSlices(u8, dst_orig[dst_end..], dst_scalar[dst_end..]);
}

test "xor_slice SIMD matches xor_slice_scalar across lengths 0..=2051" {
    var prng = stdx.Prng.from_seed(0x584f5253494d4401);
    var len: u32 = 0;
    while (len <= 2051) : (len += 1) {
        const dst_off: u32 = len % 32;
        const src_off: u32 = (len * 7 + 3) % 32;
        try verify_xor_parity_case(&prng, len, dst_off, src_off);
    }
}

test "xor_slice SIMD matches xor_slice_scalar across all unaligned offsets 0..31" {
    var prng = stdx.Prng.from_seed(0x584f5253494d4402);
    const key_lengths = [_]u32{
        0,  1,  7,    8,    15,   16,   17,   31,   32, 33,
        63, 64, 1088, 1128, 1208, 1279, 1440, 2051,
    };

    for (key_lengths) |len| {
        var dst_off: u32 = 0;
        while (dst_off < 32) : (dst_off += 1) {
            var src_off: u32 = 0;
            while (src_off < 32) : (src_off += 1) {
                try verify_xor_parity_case(&prng, len, dst_off, src_off);
            }
        }
    }
}
