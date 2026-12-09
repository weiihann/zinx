const std = @import("std");
const stdx = @import("stdx");
const tables = @import("tables.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const source_symbols_min: u16 = 1;
pub const source_symbols_max: u16 = 8192;
pub const X_MIN: u8 = 4;
pub const x_max: u8 = 129;
pub const half_min: u8 = 5;
pub const half_max: u8 = 16;
pub const max_v: u32 = 1 << 20;
pub const max_degree: u8 = 40;
pub const max_triples: u16 = 65521;
pub const intermediate_symbols_max: u16 = 8419;

comptime {
    comptime_assert(source_symbols_min == 1);
    comptime_assert(source_symbols_max == 8192);
    comptime_assert(X_MIN == 4);
    comptime_assert(x_max == 129);
    comptime_assert(half_min == 5);
    comptime_assert(half_max == 16);
    comptime_assert(max_degree == 40);
    comptime_assert(max_triples == 65521);
    comptime_assert(tables.SYSTEMATIC_INDEX.len == source_symbols_max);
    comptime_assert(tables.SMALL_PRIMES[tables.SMALL_PRIMES.len - 1] == intermediate_symbols_max);
}

pub const Error = error{
    InvalidSourceSymbolCount,
    InvalidEncodingSymbolId,
};

pub const Triple = struct {
    d: u8,
    a: u16,
    b: u16,
};

pub const LtSequence = struct {
    symbols: [max_degree]u16,
    len: u8,

    pub fn slice(self: *const LtSequence) []const u16 {
        assert(self.len >= 1);
        assert(self.len <= max_degree);
        return self.symbols[0..self.len];
    }
};

pub const LdpcTriple = [3]u16;

/// Compute RFC 5053 section 5.4.4.1 random generator `Rand[X, i, m]`.
pub fn rand(x: u16, i: u8, m: u32) u32 {
    assert(m > 0);
    const v0_index: u8 = @truncate((@as(u32, x) + @as(u32, i)) & 0xff);
    const v1_index: u8 = @truncate(((@as(u32, x) >> 8) + @as(u32, i)) & 0xff);
    const result = (tables.V0[v0_index] ^ tables.V1[v1_index]) % m;
    assert(result < m);
    return result;
}

/// Compute RFC 5053 section 5.4.4.2 degree generator `Deg(v)`.
pub fn deg(v: u32) u8 {
    assert(v < max_v);
    const result: u8 = switch (v) {
        0...10240 => 1,
        10241...491581 => 2,
        491582...712793 => 3,
        712794...831694 => 4,
        831695...948445 => 10,
        948446...1032188 => 11,
        1032189...1048575 => 40,
        else => unreachable,
    };
    assert(result >= 1);
    assert(result <= max_degree);
    return result;
}

/// RFC 5053 section 5.4.2.3 code parameters with Monad's `MATCH-001` K=1,2,3 rules.
pub const CodeParameters = struct {
    num_source_symbols: u16,
    num_ldpc_symbols: u16,
    num_half_symbols: u8,
    num_intermediate_symbols: u16,
    num_intermediate_symbols_prime: u16,
    systematic_index: u16,

    pub fn init(num_source_symbols: u32) Error!CodeParameters {
        if (num_source_symbols < source_symbols_min or num_source_symbols > source_symbols_max) {
            return error.InvalidSourceSymbolCount;
        }

        const k: u16 = @intCast(num_source_symbols);
        const x = determine_x(k);
        const s = determine_num_ldpc_symbols(k, x);
        const h = determine_num_half_symbols(k, s);
        const l: u16 = k + s + @as(u16, h);
        const l_prime = smallest_prime_greater_or_equal(l);
        const j_k = tables.SYSTEMATIC_INDEX[k - source_symbols_min];

        assert(l <= intermediate_symbols_max);
        assert(l_prime >= l);
        assert(l_prime <= intermediate_symbols_max);

        return .{
            .num_source_symbols = k,
            .num_ldpc_symbols = s,
            .num_half_symbols = h,
            .num_intermediate_symbols = l,
            .num_intermediate_symbols_prime = l_prime,
            .systematic_index = j_k,
        };
    }

    pub fn num_redundant_intermediate_symbols(self: *const CodeParameters) u16 {
        assert(self.num_ldpc_symbols >= 5);
        assert(self.num_half_symbols >= half_min);
        const redundant = self.num_ldpc_symbols + @as(u16, self.num_half_symbols);
        assert(redundant + self.num_source_symbols == self.num_intermediate_symbols);
        return redundant;
    }

    /// Compute RFC 5053 section 5.4.4.4 `Trip[K, X]` with safe `DIV-012` ESI check.
    pub fn trip(self: *const CodeParameters, encoding_symbol_id: u32) Error!Triple {
        if (encoding_symbol_id >= max_triples) {
            return error.InvalidEncodingSymbolId;
        }

        const q: u64 = max_triples;
        const j: u64 = self.systematic_index;
        const a_coeff: u64 = (53591 + j * 997) % q;
        const b_coeff: u64 = (10267 * (j + 1)) % q;
        const y: u16 = @intCast((b_coeff + @as(u64, encoding_symbol_id) * a_coeff) % q);

        const v = rand(y, 0, max_v);
        const d = deg(v);
        const l_prime: u32 = self.num_intermediate_symbols_prime;
        assert(l_prime >= 2);

        const a: u16 = @intCast(1 + rand(y, 1, l_prime - 1));
        const b: u16 = @intCast(rand(y, 2, l_prime));

        assert(a >= 1);
        assert(a < self.num_intermediate_symbols_prime);
        assert(b < self.num_intermediate_symbols_prime);

        return .{ .d = d, .a = a, .b = b };
    }

    /// Compute sorted distinct LT intermediate symbol indices (RFC 5053 section 5.4.4.3).
    pub fn lt_sequence(self: *const CodeParameters, encoding_symbol_id: u32) Error!LtSequence {
        const t = try self.trip(encoding_symbol_id);
        const l: u32 = self.num_intermediate_symbols;
        const l_prime: u32 = self.num_intermediate_symbols_prime;
        assert(l <= l_prime);

        const count: u8 = @intCast(@min(@as(u32, t.d), l));
        assert(count >= 1);
        assert(count <= max_degree);

        var result: LtSequence = .{
            .symbols = [_]u16{0} ** max_degree,
            .len = count,
        };

        var b: u32 = t.b;
        const a: u32 = t.a;
        var idx: u8 = 0;
        while (idx < count) : (idx += 1) {
            var skips: u32 = 0;
            while (b >= l and skips < l_prime) : (skips += 1) {
                b = (b + a) % l_prime;
            }
            assert(b < l);
            result.symbols[idx] = @intCast(b);
            b = (b + a) % l_prime;
        }

        sort_u16_ascending(result.symbols[0..count]);
        return result;
    }

    /// Generate the 3 sorted LDPC row indices for a source symbol (RFC 5053 section 5.4.2.3).
    pub fn ldpc_triple(self: *const CodeParameters, source_symbol: u16) LdpcTriple {
        assert(source_symbol < self.num_source_symbols);
        const s: u32 = self.num_ldpc_symbols;
        assert(s >= 5);

        const sym: u32 = source_symbol;
        const a: u32 = 1 + ((sym / s) % (s - 1));
        const b1: u16 = @intCast(sym % s);
        const b2: u16 = @intCast((@as(u32, b1) + a) % s);
        const b3: u16 = @intCast((@as(u32, b2) + a) % s);

        var out: LdpcTriple = .{ b1, b2, b3 };
        sort_u16_ascending(&out);
        assert(out[0] < out[1]);
        assert(out[1] < out[2]);
        return out;
    }

    /// Emit `(row, col)` entries for `G_LDPC` (RFC 5053 section 5.4.2.3).
    pub fn g_ldpc(
        self: *const CodeParameters,
        context: anytype,
        comptime set_element: fn (@TypeOf(context), u16, u16) void,
    ) void {
        assert(self.num_source_symbols >= source_symbols_min);
        assert(self.num_source_symbols <= source_symbols_max);

        var col: u16 = 0;
        while (col < self.num_source_symbols) : (col += 1) {
            const rows = self.ldpc_triple(col);
            set_element(context, rows[0], col);
            set_element(context, rows[1], col);
            set_element(context, rows[2], col);
        }
    }

    /// Emit `(row, col)` entries for `G_Half` (RFC 5053 section 5.4.2.3).
    pub fn g_half(
        self: *const CodeParameters,
        context: anytype,
        comptime set_element: fn (@TypeOf(context), u16, u16) void,
    ) void {
        const h: u8 = self.num_half_symbols;
        assert(h >= half_min);
        assert(h <= half_max);

        const h_prime: u8 = (h + 1) >> 1;
        const cols_total: u16 = self.num_source_symbols + self.num_ldpc_symbols;
        const gray_limit: u32 = @as(u32, 1) << @intCast(h);

        var gray_index: u32 = 0;
        var col: u16 = 0;
        while (col < cols_total) : (col += 1) {
            const mask = next_gray_weight(h_prime, gray_limit, &gray_index);
            var row: u8 = 0;
            while (row < h) : (row += 1) {
                const bit: u32 = @as(u32, 1) << @intCast(row);
                if ((mask & bit) != 0) {
                    set_element(context, row, col);
                }
            }
        }
    }
};

fn next_gray_weight(target_weight: u8, limit: u32, index: *u32) u32 {
    assert(target_weight > 0);
    assert(limit <= (@as(u32, 1) << half_max));

    while (index.* < limit) {
        const i = index.*;
        index.* = i + 1;
        const gray = i ^ (i >> 1);
        if (@popCount(gray) == target_weight) {
            assert(gray < limit);
            return gray;
        }
    }
    unreachable;
}

fn determine_x(num_source_symbols: u16) u8 {
    assert(num_source_symbols >= source_symbols_min);
    assert(num_source_symbols <= source_symbols_max);

    const target: u32 = 2 * @as(u32, num_source_symbols);
    var lo: u16 = X_MIN;
    var hi: u16 = @as(u16, x_max) + 1;
    var steps: u8 = 0;
    while (lo < hi and steps < 16) : (steps += 1) {
        const mid = lo + (hi - lo) / 2;
        const prod: u32 = @as(u32, mid) * @as(u32, mid - 1);
        if (prod >= target) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    assert(lo == hi);
    assert(lo >= X_MIN);
    assert(lo <= x_max);
    return @intCast(lo);
}

fn smallest_prime_greater_or_equal(prime_min: u16) u16 {
    assert(prime_min <= intermediate_symbols_max);

    var lo: u16 = 0;
    var hi: u16 = tables.SMALL_PRIMES.len;
    var steps: u8 = 0;
    while (lo < hi and steps < 16) : (steps += 1) {
        const mid = lo + (hi - lo) / 2;
        if (tables.SMALL_PRIMES[mid] >= prime_min) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    assert(lo < tables.SMALL_PRIMES.len);
    const prime = tables.SMALL_PRIMES[lo];
    assert(prime >= prime_min);
    return prime;
}

fn determine_num_ldpc_symbols(num_source_symbols: u16, x: u8) u16 {
    assert(num_source_symbols >= source_symbols_min);
    assert(x >= X_MIN);

    const ceil_k_div_100: u16 = (num_source_symbols + 99) / 100;
    const min_ldpc: u16 = ceil_k_div_100 + @as(u16, x);
    const s = smallest_prime_greater_or_equal(min_ldpc);
    assert(s >= 5);
    assert(s >= min_ldpc);
    return s;
}

fn choose(n: u8, k: u8) u16 {
    assert(k <= n);
    assert(n <= half_max);

    var acc: u32 = 1;
    var val: u8 = k + 1;
    while (val <= n) : (val += 1) {
        acc *= @as(u32, val);
    }
    var denom: u8 = 2;
    while (denom <= n - k) : (denom += 1) {
        acc /= @as(u32, denom);
    }
    assert(acc <= std.math.maxInt(u16));
    return @intCast(acc);
}

fn determine_num_half_symbols(num_source_symbols: u16, num_ldpc_symbols: u16) u8 {
    assert(num_source_symbols >= source_symbols_min);
    assert(num_ldpc_symbols >= 5);

    const target: u16 = num_source_symbols + num_ldpc_symbols;
    var h: u8 = half_min;
    while (h <= half_max) : (h += 1) {
        const h_prime: u8 = (h + 1) >> 1;
        if (choose(h, h_prime) >= target) {
            assert(h >= half_min);
            assert(h <= half_max);
            return h;
        }
    }
    unreachable;
}

fn sort_u16_ascending(items: []u16) void {
    assert(items.len <= max_degree);
    var i: u8 = 1;
    const len: u8 = @intCast(items.len);
    while (i < len) : (i += 1) {
        const key = items[i];
        var j: u8 = i;
        while (j > 0 and items[j - 1] > key) : (j -= 1) {
            items[j] = items[j - 1];
        }
        items[j] = key;
    }
    if (len >= 2) {
        assert(items[0] <= items[len - 1]);
    }
}
