const std = @import("std");
const assert = std.debug.assert;

const Secp256k1 = std.crypto.ecc.Secp256k1;
const Fe = Secp256k1.Fe;
const scalar_mod = Secp256k1.scalar;

fn comptime_assert(comptime condition: bool) void {
    if (!condition) @compileError("comptime assertion failed");
}

/// GLV endomorphism field cube root of unity: `beta^3 == 1 (mod p)`.
const beta_fe: Fe = Fe.fromInt(
    55594575648329892869085402983802832744385952214688224221778511981742606582254,
) catch unreachable;

comptime {
    comptime_assert(beta_fe.sq().mul(beta_fe).equivalent(Fe.one));
}

pub const AffPoint = struct {
    x: Fe,
    y: Fe,

    pub fn neg(self: AffPoint) AffPoint {
        assert(!self.x.isZero() or !self.y.isZero());
        assert(self.y.neg().neg().equivalent(self.y));
        return .{ .x = self.x, .y = self.y.neg() };
    }

    pub fn endo(self: AffPoint) AffPoint {
        const rx = self.x.mul(beta_fe);
        assert(!rx.isZero() or self.x.isZero());
        assert(self.y.equivalent(self.y));
        return .{ .x = rx, .y = self.y };
    }

    pub fn to_compressed(self: AffPoint) [33]u8 {
        var out: [33]u8 = undefined;
        out[0] = if (self.y.isOdd()) 0x03 else 0x02;
        out[1..33].* = self.x.toBytes(.big);
        assert(out[0] == 0x02 or out[0] == 0x03);
        assert(out.len == 33);
        return out;
    }

    pub fn from_std(p: Secp256k1) AffPoint {
        const a = p.affineCoordinates();
        assert(!a.x.isZero() or !a.y.isZero());
        assert(a.x.equivalent(a.x));
        return .{ .x = a.x, .y = a.y };
    }
};

pub const JacPoint = struct {
    x: Fe,
    y: Fe,
    z: Fe,

    pub const identity: JacPoint = .{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    pub fn from_affine(p: AffPoint) JacPoint {
        assert(!p.x.isZero() or !p.y.isZero());
        assert(Fe.one.equivalent(Fe.one));
        return .{ .x = p.x, .y = p.y, .z = Fe.one };
    }

    pub fn is_identity(self: JacPoint) bool {
        const z0 = self.z.isZero();
        assert(z0 == self.z.equivalent(Fe.zero));
        assert(!z0 or self.z.isZero());
        return z0;
    }

    /// Jacobian point doubling for `y^2 = x^3 + 7` (`a = 0`, EFD `dbl-2009-l`: 2M + 5S).
    pub fn dbl(self: JacPoint) JacPoint {
        if (self.z.isZero() or self.y.isZero()) return identity;
        const a = self.x.sq();
        const b = self.y.sq();
        const c = b.sq();
        const x_plus_b = self.x.add(b);
        const d = x_plus_b.sq().sub(a).sub(c).dbl();
        const e = a.dbl().add(a);
        const f = e.sq();
        const x3 = f.sub(d.dbl());
        const c8 = c.dbl().dbl().dbl();
        const y3 = e.mul(d.sub(x3)).sub(c8);
        const z3 = self.y.mul(self.z).dbl();
        assert(!z3.isZero() or self.y.isZero() or self.z.isZero());
        assert(x3.equivalent(x3));
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Mixed Jacobian + Affine addition (`q.z == 1`, EFD `madd-2007-bl`: 7M + 4S).
    pub fn add_mixed(self: JacPoint, q: AffPoint) JacPoint {
        if (self.z.isZero()) return from_affine(q);
        const z1z1 = self.z.sq();
        const qx_z2 = q.x.mul(z1z1);
        const qy_z3 = q.y.mul(self.z).mul(z1z1);
        const h = qx_z2.sub(self.x);
        const r = qy_z3.sub(self.y).dbl();
        if (h.isZero()) {
            if (r.isZero()) return self.dbl();
            return identity;
        }
        const hh = h.sq();
        const i = hh.dbl().dbl();
        const j = h.mul(i);
        const v = self.x.mul(i);
        const x3 = r.sq().sub(j).sub(v.dbl());
        const y3 = r.mul(v.sub(x3)).sub(self.y.mul(j).dbl());
        const z3 = self.z.add(h).sq().sub(z1z1).sub(hh);
        assert(!z3.isZero() or h.isZero());
        assert(x3.equivalent(x3));
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// General Jacobian addition (`add-2007-bl`: 11M + 5S).
    pub fn add(self: JacPoint, q: JacPoint) JacPoint {
        if (self.z.isZero()) return q;
        if (q.z.isZero()) return self;
        const z1z1 = self.z.sq();
        const z2z2 = q.z.sq();
        const px_z2 = self.x.mul(z2z2);
        const qx_z2 = q.x.mul(z1z1);
        const py_z3 = self.y.mul(q.z).mul(z2z2);
        const qy_z3 = q.y.mul(self.z).mul(z1z1);
        const h = qx_z2.sub(px_z2);
        const r = qy_z3.sub(py_z3).dbl();
        if (h.isZero()) {
            if (r.isZero()) return self.dbl();
            return identity;
        }
        const i = h.dbl().sq();
        const j = h.mul(i);
        const v = px_z2.mul(i);
        const x3 = r.sq().sub(j).sub(v.dbl());
        const y3 = r.mul(v.sub(x3)).sub(py_z3.mul(j).dbl());
        const z3 = self.z.add(q.z).sq().sub(z1z1).sub(z2z2).mul(h);
        assert(!z3.isZero() or h.isZero());
        assert(x3.equivalent(x3));
        return .{ .x = x3, .y = y3, .z = z3 };
    }

    /// Constant-time conditional move: if `cond == 1`, overwrite `self` with `other`.
    pub fn cmov(self: *JacPoint, other: JacPoint, cond: u1) void {
        assert(cond == 0 or cond == 1);
        self.x.cMov(other.x, cond);
        self.y.cMov(other.y, cond);
        self.z.cMov(other.z, cond);
        assert(cond == 0 or self.z.equivalent(other.z));
    }

    pub fn to_affine(self: JacPoint) ?AffPoint {
        if (self.z.isZero()) return null;
        const z_inv = self.z.invert();
        const z_inv2 = z_inv.sq();
        const z_inv3 = z_inv2.mul(z_inv);
        const ax = self.x.mul(z_inv2);
        const ay = self.y.mul(z_inv3);
        assert(!ax.isZero() or !ay.isZero());
        assert(z_inv.mul(self.z).equivalent(Fe.one));
        return .{ .x = ax, .y = ay };
    }
};

const g_aff: AffPoint = .{ .x = Secp256k1.basePoint.x, .y = Secp256k1.basePoint.y };

fn batch_to_affine(comptime n: usize, jacs: *const [n]JacPoint) [n]AffPoint {
    comptime_assert(n >= 1);
    var prefix: [n]Fe = undefined;
    prefix[0] = jacs[0].z;
    var i: usize = 1;
    while (i < n) : (i += 1) {
        prefix[i] = prefix[i - 1].mul(jacs[i].z);
    }
    var inv_acc = prefix[n - 1].invert();
    var out: [n]AffPoint = undefined;
    i = n;
    while (i > 1) {
        i -= 1;
        const z_inv = inv_acc.mul(prefix[i - 1]);
        inv_acc = inv_acc.mul(jacs[i].z);
        out[i] = scale_jac_to_aff(jacs[i], z_inv);
    }
    out[0] = scale_jac_to_aff(jacs[0], inv_acc);
    assert(out.len == n);
    return out;
}

/// Comptime signed-4-bit fixed-base table for `G`: `table[w][j] = (j + 1) * 16^w * G`.
/// 65 windows x 8 affine points = 32.5 KiB (fits in L1d), computed with ONE batch inversion.
const g_comb_table: [65][8]AffPoint = blk: {
    @setEvalBranchQuota(2_000_000);
    var jacs: [65 * 8]JacPoint = undefined;
    var base = JacPoint.from_affine(g_aff);
    var w: usize = 0;
    while (w < 65) : (w += 1) {
        jacs[w * 8] = base;
        var cur = base;
        var j: usize = 1;
        while (j < 8) : (j += 1) {
            cur = cur.add(base);
            jacs[w * 8 + j] = cur;
        }
        base = base.dbl().dbl().dbl().dbl();
    }
    const flat = batch_to_affine(65 * 8, &jacs);
    var tbl: [65][8]AffPoint = undefined;
    for (0..65) |wi| {
        for (0..8) |ji| tbl[wi][ji] = flat[wi * 8 + ji];
    }
    break :blk tbl;
};

/// Comptime wNAF odd-multiple tables (`w = 5`: `{1, 3, ..., 15}`) for `G` and `phi(G)`.
const g_wnaf_table: [8]AffPoint = blk: {
    @setEvalBranchQuota(500_000);
    var jacs: [8]JacPoint = undefined;
    const g1 = JacPoint.from_affine(g_aff);
    const g2 = g1.dbl();
    jacs[0] = g1;
    var i: usize = 1;
    while (i < 8) : (i += 1) {
        jacs[i] = jacs[i - 1].add(g2);
    }
    break :blk batch_to_affine(8, &jacs);
};

const endo_g_wnaf_table: [8]AffPoint = blk: {
    @setEvalBranchQuota(50_000);
    var tbl: [8]AffPoint = undefined;
    for (0..8) |i| tbl[i] = g_wnaf_table[i].endo();
    break :blk tbl;
};

/// Constant-time `k * G` using signed 4-bit Booth recoding over the 65-window L1d table.
pub fn mul_g_consttime(k_le: [32]u8) ?AffPoint {
    assert(k_le.len == 32);
    var digits: [65]i8 = undefined;
    var carry: i8 = 0;
    var w: usize = 0;
    while (w < 64) : (w += 1) {
        const byte = k_le[w >> 1];
        const raw: i8 = @intCast(if ((w & 1) == 0) (byte & 0x0F) else (byte >> 4));
        const val: i8 = raw + carry;
        const is_high: i8 = @intFromBool(val >= 8);
        digits[w] = val - (is_high * 16);
        carry = is_high;
    }
    digits[64] = carry;

    var acc = JacPoint.identity;
    w = 0;
    while (w < 65) : (w += 1) {
        const d = digits[w];
        const is_neg: u1 = @intFromBool(d < 0);
        const abs_d: u8 = @intCast(if (d < 0) -d else d);
        var sel_x = g_comb_table[w][0].x;
        var sel_y = g_comb_table[w][0].y;
        var j: u8 = 1;
        while (j < 8) : (j += 1) {
            const match: u1 = @intFromBool(abs_d == j + 1);
            sel_x.cMov(g_comb_table[w][j].x, match);
            sel_y.cMov(g_comb_table[w][j].y, match);
        }
        sel_y.cMov(sel_y.neg(), is_neg);
        const added = acc.add_mixed(.{ .x = sel_x, .y = sel_y });
        acc.cmov(added, @intFromBool(abs_d != 0));
    }
    assert(w == 65);
    return acc.to_affine();
}

const SignedHalf = struct {
    limbs: u128,
    neg: bool,
};

fn split_glv(s_le: [32]u8) struct { a: SignedHalf, b: SignedHalf } {
    assert(s_le.len == 32);
    const zero = [_]u8{0} ** 32;
    if (std.mem.eql(u8, &s_le, &zero)) {
        return .{
            .a = .{ .limbs = 0, .neg = false },
            .b = .{ .limbs = 0, .neg = false },
        };
    }
    var sp = Secp256k1.Endormorphism.splitScalar(s_le, .little) catch unreachable;
    var a_neg = false;
    if (sp.r1[16] != 0 or sp.r1[31] != 0) {
        sp.r1 = scalar_mod.neg(sp.r1, .little) catch zero;
        a_neg = true;
    }
    var b_neg = false;
    if (sp.r2[16] != 0 or sp.r2[31] != 0) {
        sp.r2 = scalar_mod.neg(sp.r2, .little) catch zero;
        b_neg = true;
    }
    assert(sp.r1[16] == 0 and sp.r2[16] == 0);
    return .{
        .a = .{ .limbs = std.mem.readInt(u128, sp.r1[0..16], .little), .neg = a_neg },
        .b = .{ .limbs = std.mem.readInt(u128, sp.r2[0..16], .little), .neg = b_neg },
    };
}

/// Computes width-`w` non-adjacent form (wNAF) for a 128-bit unsigned integer (signed digits).
fn compute_wnaf_128(val_in: u128, comptime width: u4, out: *[129]i8) void {
    comptime_assert(width >= 2 and width <= 6);
    assert(out.len == 129);
    @memset(out, 0);
    const mod_mask: u128 = (@as(u128, 1) << width) - 1;
    const half: i16 = @as(i16, 1) << (width - 1);
    const full: i16 = @as(i16, 1) << width;

    var k: u128 = val_in;
    var bit: usize = 0;
    while (k > 0 and bit < 129) : (bit += 1) {
        if ((k & 1) != 0) {
            var d: i16 = @intCast(k & mod_mask);
            if (d >= half) d -= full;
            out[bit] = @intCast(d);
            if (d > 0) {
                k -= @intCast(d);
            } else {
                k += @intCast(-d);
            }
        }
        k >>= 1;
    }
    assert(k == 0);
}

/// Precomputes affine odd multiples `{1P, 3P, 5P, 7P}` using ONE Montgomery batch inversion.
fn build_odd_table_4(p: AffPoint, out: *[4]AffPoint) void {
    assert(!p.x.isZero() or !p.y.isZero());
    const p1 = JacPoint.from_affine(p);
    const j2 = p1.dbl();
    const j3 = j2.add_mixed(p);
    const j4 = j2.dbl();
    const j5 = j4.add_mixed(p);
    const j6 = j3.dbl();
    const j7 = j6.add_mixed(p);

    const z3 = j3.z;
    const z5 = j5.z;
    const z7 = j7.z;
    if (z3.isZero() or z5.isZero() or z7.isZero()) {
        out[0] = p;
        out[1] = j3.to_affine() orelse p;
        out[2] = j5.to_affine() orelse p;
        out[3] = j7.to_affine() orelse p;
        return;
    }
    const z35 = z3.mul(z5);
    const inv_all = z35.mul(z7).invert();
    const inv7 = inv_all.mul(z35);
    const inv35 = inv_all.mul(z7);
    const inv5 = inv35.mul(z3);
    const inv3 = inv35.mul(z5);

    out[0] = p;
    out[1] = scale_jac_to_aff(j3, inv3);
    out[2] = scale_jac_to_aff(j5, inv5);
    out[3] = scale_jac_to_aff(j7, inv7);
    assert(out.len == 4);
}

inline fn scale_jac_to_aff(j: JacPoint, z_inv: Fe) AffPoint {
    const z_inv2 = z_inv.sq();
    return .{ .x = j.x.mul(z_inv2), .y = j.y.mul(z_inv2.mul(z_inv)) };
}

inline fn apply_wnaf_step(acc: *JacPoint, digit: i8, table: []const AffPoint, flip: bool) void {
    if (digit == 0) return;
    const is_neg = (digit < 0) != flip;
    const idx: usize = @intCast((@as(u16, @intCast(if (digit < 0) -digit else digit)) - 1) >> 1);
    const pt = if (is_neg) table[idx].neg() else table[idx];
    acc.* = acc.add_mixed(pt);
}

/// Fast variable-time `u1*G + u2*P` using 4-way GLV endomorphism + Shamir wNAF (`<=128` doublings).
pub fn mul_double_base_glv(u1_le: [32]u8, p_aff: AffPoint, u2_le: [32]u8) ?AffPoint {
    assert(u1_le.len == 32);
    assert(u2_le.len == 32);

    const s1 = split_glv(u1_le);
    const s2 = split_glv(u2_le);

    var p_tbl: [4]AffPoint = undefined;
    build_odd_table_4(p_aff, &p_tbl);
    var ep_tbl: [4]AffPoint = undefined;
    inline for (0..4) |i| ep_tbl[i] = p_tbl[i].endo();

    var w1a: [129]i8 = undefined;
    var w1b: [129]i8 = undefined;
    var w2a: [129]i8 = undefined;
    var w2b: [129]i8 = undefined;
    compute_wnaf_128(s1.a.limbs, 5, &w1a);
    compute_wnaf_128(s1.b.limbs, 5, &w1b);
    compute_wnaf_128(s2.a.limbs, 4, &w2a);
    compute_wnaf_128(s2.b.limbs, 4, &w2b);

    var acc = JacPoint.identity;
    var bit: usize = 129;
    while (bit > 0) {
        bit -= 1;
        if (!acc.is_identity()) acc = acc.dbl();
        apply_wnaf_step(&acc, w1a[bit], &g_wnaf_table, s1.a.neg);
        apply_wnaf_step(&acc, w1b[bit], &endo_g_wnaf_table, s1.b.neg);
        apply_wnaf_step(&acc, w2a[bit], &p_tbl, s2.a.neg);
        apply_wnaf_step(&acc, w2b[bit], &ep_tbl, s2.b.neg);
    }
    return acc.to_affine();
}
