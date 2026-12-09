const std = @import("std");
const builtin = @import("builtin");
const stdx = @import("stdx");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const Hash20 = [20]u8;

const flag_chunk_start: u32 = 1 << 0;
const flag_chunk_end: u32 = 1 << 1;
const flag_parent: u32 = 1 << 2;
const flag_root: u32 = 1 << 3;

const iv = [8]u32{
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
};

const msg_schedule = [7][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8 },
    .{ 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1 },
    .{ 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6 },
    .{ 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4 },
    .{ 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7 },
    .{ 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13 },
};

pub const simd_lanes: comptime_int = detect_simd_lanes();
const Vec = @Vector(simd_lanes, u32);

fn detect_simd_lanes() comptime_int {
    if (builtin.cpu.arch == .x86_64) {
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx512f)) return 16;
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) return 8;
    }
    return 4;
}

comptime {
    comptime_assert(simd_lanes == 4 or simd_lanes == 8 or simd_lanes == 16);
    comptime_assert(iv[0] == 0x6A09E667);
}

inline fn rotr_scalar(x: u32, comptime shift: u5) u32 {
    return (x >> shift) | (x << (@as(u5, @intCast(32 - @as(u6, shift)))));
}

inline fn g_scalar(
    v: *[16]u32,
    comptime a: usize,
    comptime b: usize,
    comptime c: usize,
    comptime d: usize,
    mx: u32,
    my: u32,
) void {
    v[a] = v[a] +% v[b] +% mx;
    v[d] = rotr_scalar(v[d] ^ v[a], 16);
    v[c] = v[c] +% v[d];
    v[b] = rotr_scalar(v[b] ^ v[c], 12);
    v[a] = v[a] +% v[b] +% my;
    v[d] = rotr_scalar(v[d] ^ v[a], 8);
    v[c] = v[c] +% v[d];
    v[b] = rotr_scalar(v[b] ^ v[c], 7);
}

fn compress_scalar(
    cv: [8]u32,
    m: *const [16]u32,
    counter_low: u32,
    block_len: u32,
    flags: u32,
) [8]u32 {
    assert(block_len <= 64);
    assert(flags <= 0x0F);
    var v = [16]u32{
        cv[0],       cv[1], cv[2],     cv[3],
        cv[4],       cv[5], cv[6],     cv[7],
        iv[0],       iv[1], iv[2],     iv[3],
        counter_low, 0,     block_len, flags,
    };
    inline for (0..7) |r| {
        const s = msg_schedule[r];
        g_scalar(&v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g_scalar(&v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g_scalar(&v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g_scalar(&v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g_scalar(&v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g_scalar(&v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g_scalar(&v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g_scalar(&v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    var out: [8]u32 = undefined;
    inline for (0..8) |i| {
        out[i] = v[i] ^ v[i + 8];
    }
    return out;
}

inline fn rotr_vec(x: Vec, comptime shift: u5) Vec {
    const r: @Vector(simd_lanes, u5) = @splat(shift);
    const l: @Vector(simd_lanes, u5) = @splat(@intCast(32 - @as(u6, shift)));
    return (x >> r) | (x << l);
}

inline fn g_vec(
    v: *[16]Vec,
    comptime a: usize,
    comptime b: usize,
    comptime c: usize,
    comptime d: usize,
    mx: Vec,
    my: Vec,
) void {
    v[a] = v[a] +% v[b] +% mx;
    v[d] = rotr_vec(v[d] ^ v[a], 16);
    v[c] = v[c] +% v[d];
    v[b] = rotr_vec(v[b] ^ v[c], 12);
    v[a] = v[a] +% v[b] +% my;
    v[d] = rotr_vec(v[d] ^ v[a], 8);
    v[c] = v[c] +% v[d];
    v[b] = rotr_vec(v[b] ^ v[c], 7);
}

fn compress_vec(
    cv: [8]Vec,
    m: *const [16]Vec,
    counter_low: u32,
    block_len: u32,
    flags: u32,
) [8]Vec {
    assert(block_len <= 64);
    assert(flags <= 0x0F);
    var v = [16]Vec{
        cv[0],               cv[1],         cv[2],             cv[3],
        cv[4],               cv[5],         cv[6],             cv[7],
        @splat(iv[0]),       @splat(iv[1]), @splat(iv[2]),     @splat(iv[3]),
        @splat(counter_low), @splat(0),     @splat(block_len), @splat(flags),
    };
    inline for (0..7) |r| {
        const s = msg_schedule[r];
        g_vec(&v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g_vec(&v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g_vec(&v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g_vec(&v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g_vec(&v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g_vec(&v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g_vec(&v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g_vec(&v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    var out: [8]Vec = undefined;
    inline for (0..8) |i| {
        out[i] = v[i] ^ v[i + 8];
    }
    return out;
}

inline fn load_block_words(src: []const u8) [16]u32 {
    var words = [_]u32{0} ** 16;
    if (src.len == 64) {
        inline for (0..16) |w| {
            words[w] = std.mem.readInt(u32, src[w * 4 ..][0..4], .little);
        }
        return words;
    }
    var padded = [_]u8{0} ** 64;
    @memcpy(padded[0..src.len], src);
    inline for (0..16) |w| {
        words[w] = std.mem.readInt(u32, padded[w * 4 ..][0..4], .little);
    }
    return words;
}

inline fn words_to_hash20(words: *const [8]u32) Hash20 {
    var out: Hash20 = undefined;
    inline for (0..5) |w| {
        std.mem.writeInt(u32, out[w * 4 ..][0..4], words[w], .little);
    }
    return out;
}

/// Direct single-block BLAKE3 compression for 40-byte Merkle internal node pairs.
pub fn hash_pair_fast(left: *const Hash20, right: *const Hash20) Hash20 {
    assert(left.len == 20);
    assert(right.len == 20);
    var m = [_]u32{0} ** 16;
    inline for (0..5) |w| {
        m[w] = std.mem.readInt(u32, left[w * 4 ..][0..4], .little);
        m[w + 5] = std.mem.readInt(u32, right[w * 4 ..][0..4], .little);
    }
    const out = compress_scalar(iv, &m, 0, 40, flag_chunk_start | flag_chunk_end | flag_root);
    return words_to_hash20(&out);
}

fn compress_chunk_scalar(chunk: []const u8, counter: u32, extra_end_flag: u32) [8]u32 {
    assert(chunk.len <= 1024);
    assert(extra_end_flag == 0 or extra_end_flag == flag_root);
    var cv = iv;
    if (chunk.len <= 64) {
        const m = load_block_words(chunk);
        return compress_scalar(
            cv,
            &m,
            counter,
            @intCast(chunk.len),
            flag_chunk_start | flag_chunk_end | extra_end_flag,
        );
    }

    var m0: [16]u32 = undefined;
    inline for (0..16) |w| m0[w] = std.mem.readInt(u32, chunk[w * 4 ..][0..4], .little);
    cv = compress_scalar(cv, &m0, counter, 64, flag_chunk_start);

    var offset: usize = 64;
    while (chunk.len - offset > 64) : (offset += 64) {
        var m: [16]u32 = undefined;
        inline for (0..16) |w| {
            m[w] = std.mem.readInt(u32, chunk[offset + w * 4 ..][0..4], .little);
        }
        cv = compress_scalar(cv, &m, counter, 64, 0);
    }
    const rem = chunk[offset..];
    const ml = load_block_words(rem);
    return compress_scalar(cv, &ml, counter, @intCast(rem.len), flag_chunk_end | extra_end_flag);
}

/// Fast 20-byte BLAKE3 leaf hash optimized for RaptorCast chunks (`<= 2048` bytes).
pub fn hash_leaf_fast(data: []const u8) Hash20 {
    if (data.len <= 1024) {
        const out = compress_chunk_scalar(data, 0, flag_root);
        const result = words_to_hash20(&out);
        assert(result.len == 20);
        return result;
    }
    if (data.len <= 2048) {
        const cv0 = compress_chunk_scalar(data[0..1024], 0, 0);
        const cv1 = compress_chunk_scalar(data[1024..], 1, 0);
        var m: [16]u32 = undefined;
        inline for (0..8) |i| {
            m[i] = cv0[i];
            m[i + 8] = cv1[i];
        }
        const root = compress_scalar(iv, &m, 0, 64, flag_parent | flag_root);
        const result = words_to_hash20(&root);
        assert(result.len == 20);
        return result;
    }
    var full: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(data, &full, .{});
    assert(full.len == 32);
    return full[0..20].*;
}

/// SIMD-parallel pair hashing: `parent[i] = hash_pair(children[2i], children[2i+1])`.
pub fn hash_pairs_batch(children: []const Hash20, parents: []Hash20) void {
    assert(children.len >= parents.len * 2);
    assert(parents.len <= 16_384);

    var i: usize = 0;
    while (i + simd_lanes <= parents.len) : (i += simd_lanes) {
        var m = [_]Vec{@splat(0)} ** 16;
        inline for (0..simd_lanes) |lane| {
            const left = &children[(i + lane) * 2];
            const right = &children[(i + lane) * 2 + 1];
            inline for (0..5) |w| {
                m[w][lane] = std.mem.readInt(u32, left[w * 4 ..][0..4], .little);
                m[w + 5][lane] = std.mem.readInt(u32, right[w * 4 ..][0..4], .little);
            }
        }
        const init_cv = splat_iv();
        const out = compress_vec(
            init_cv,
            &m,
            0,
            40,
            flag_chunk_start | flag_chunk_end | flag_root,
        );
        inline for (0..simd_lanes) |lane| {
            inline for (0..5) |w| {
                std.mem.writeInt(u32, parents[i + lane][w * 4 ..][0..4], out[w][lane], .little);
            }
        }
    }
    while (i < parents.len) : (i += 1) {
        parents[i] = hash_pair_fast(&children[i * 2], &children[i * 2 + 1]);
    }
}

fn splat_iv() [8]Vec {
    var out: [8]Vec = undefined;
    inline for (0..8) |i| out[i] = @splat(iv[i]);
    assert(out[0][0] == iv[0]);
    assert(out[7][0] == iv[7]);
    return out;
}

fn compress_chunk_vec(
    base_ptr: [*]const u8,
    stride: usize,
    chunk_offset: usize,
    chunk_len: usize,
    counter: u32,
    extra_end_flag: u32,
) [8]Vec {
    @setEvalBranchQuota(10_000);
    assert(chunk_len <= 1024);
    assert(stride >= chunk_offset + chunk_len);

    var cv = splat_iv();
    var off: usize = 0;
    var first = true;
    while (true) {
        const rem = chunk_len - off;
        const take: usize = @min(rem, 64);
        const is_last = (off + take) == chunk_len;
        var flags: u32 = 0;
        if (first) flags |= flag_chunk_start;
        if (is_last) flags |= flag_chunk_end | extra_end_flag;

        var m = [_]Vec{@splat(0)} ** 16;
        if (take == 64) {
            inline for (0..simd_lanes) |lane| {
                const p = base_ptr + lane * stride + chunk_offset + off;
                inline for (0..16) |w| {
                    m[w][lane] = std.mem.readInt(u32, p[w * 4 ..][0..4], .little);
                }
            }
        } else {
            inline for (0..simd_lanes) |lane| {
                const p = base_ptr + lane * stride + chunk_offset + off;
                const words = load_block_words(p[0..take]);
                inline for (0..16) |w| m[w][lane] = words[w];
            }
        }

        cv = compress_vec(cv, &m, counter, @intCast(take), flags);
        first = false;
        off += take;
        if (is_last) break;
    }
    return cv;
}

/// SIMD-parallel leaf hashing for `count` equal-length slices stored at constant `stride`.
pub fn hash_leaves_strided(
    base_ptr: [*]const u8,
    stride: usize,
    leaf_len: usize,
    count: usize,
    out_hashes: []Hash20,
) void {
    assert(out_hashes.len >= count);
    assert(stride >= leaf_len);

    if (leaf_len > 2048) {
        var idx: usize = 0;
        while (idx < count) : (idx += 1) {
            out_hashes[idx] = hash_leaf_fast((base_ptr + idx * stride)[0..leaf_len]);
        }
        return;
    }

    var i: usize = 0;
    while (i + simd_lanes <= count) : (i += simd_lanes) {
        const batch_ptr = base_ptr + i * stride;
        const roots = if (leaf_len <= 1024)
            compress_chunk_vec(batch_ptr, stride, 0, leaf_len, 0, flag_root)
        else blk: {
            const cv0 = compress_chunk_vec(batch_ptr, stride, 0, 1024, 0, 0);
            const cv1 = compress_chunk_vec(batch_ptr, stride, 1024, leaf_len - 1024, 1, 0);
            var pm: [16]Vec = undefined;
            inline for (0..8) |w| {
                pm[w] = cv0[w];
                pm[w + 8] = cv1[w];
            }
            break :blk compress_vec(splat_iv(), &pm, 0, 64, flag_parent | flag_root);
        };
        inline for (0..simd_lanes) |lane| {
            inline for (0..5) |w| {
                const dst = out_hashes[i + lane][w * 4 ..][0..4];
                std.mem.writeInt(u32, dst, roots[w][lane], .little);
            }
        }
    }
    while (i < count) : (i += 1) {
        out_hashes[i] = hash_leaf_fast((base_ptr + i * stride)[0..leaf_len]);
    }
}
