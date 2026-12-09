const std = @import("std");
const assert = std.debug.assert;

fn comptime_assert(comptime condition: bool) void {
    if (!condition) {
        @compileError("comptime assertion failed");
    }
}

const SigningDomain = @import("signing_domain.zig").SigningDomain;

const Secp256k1 = std.crypto.ecc.Secp256k1;
const Scalar = Secp256k1.scalar.Scalar;
const Fe = Secp256k1.Fe;
const Blake3 = std.crypto.hash.Blake3;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const secret_key_bytes: u32 = 32;
pub const compressed_public_key_bytes: u32 = 33;
pub const uncompressed_public_key_bytes: u32 = 65;
pub const signature_bytes: u32 = 65;
pub const node_id_hash_bytes: u32 = 20;

pub const NodeIdHash = [node_id_hash_bytes]u8;

/// Curve order `n` of secp256k1.
pub const curve_order_n: u256 = Secp256k1.scalar.field_order;
/// Largest canonical low-S scalar allowed (`floor(n / 2)`, EIP-2 / libsecp256k1).
pub const curve_order_n_half: u256 = curve_order_n >> 1;
/// Prime field modulus `p` of secp256k1.
pub const field_order_p: u256 = Fe.field_order;

comptime {
    comptime_assert(curve_order_n ==
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141);
    comptime_assert(curve_order_n_half ==
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0);
    comptime_assert((curve_order_n_half * 2) + 1 == curve_order_n);
    comptime_assert(field_order_p ==
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F);
}

pub const Error = error{
    InvalidSecretKey,
    InvalidPublicKey,
    InvalidSignatureLength,
    InvalidRecoveryId,
    InvalidSignature,
    HighSSignature,
    RecoveryFailed,
    VerificationFailed,
};

/// Validated non-identity secp256k1 public key stored in canonical 33-byte compressed SEC1 form.
pub const PublicKey = struct {
    compressed: [compressed_public_key_bytes]u8,

    pub fn from_slice(bytes: []const u8) Error!PublicKey {
        if (bytes.len != compressed_public_key_bytes and
            bytes.len != uncompressed_public_key_bytes)
        {
            return error.InvalidPublicKey;
        }
        const tag = bytes[0];
        if (bytes.len == compressed_public_key_bytes and tag != 0x02 and tag != 0x03) {
            return error.InvalidPublicKey;
        }
        if (bytes.len == uncompressed_public_key_bytes and tag != 0x04) {
            return error.InvalidPublicKey;
        }

        const point = Secp256k1.fromSec1(bytes) catch return error.InvalidPublicKey;
        point.rejectIdentity() catch return error.InvalidPublicKey;
        const result = from_point(point);
        assert(result.compressed[0] == 0x02 or result.compressed[0] == 0x03);
        assert(result.compressed.len == compressed_public_key_bytes);
        return result;
    }

    pub fn from_compressed(bytes: *const [compressed_public_key_bytes]u8) Error!PublicKey {
        assert(bytes.len == compressed_public_key_bytes);
        const result = try from_slice(bytes[0..]);
        assert(std.mem.eql(u8, &result.compressed, bytes));
        return result;
    }

    pub fn from_uncompressed(bytes: *const [uncompressed_public_key_bytes]u8) Error!PublicKey {
        assert(bytes.len == uncompressed_public_key_bytes);
        const result = try from_slice(bytes[0..]);
        assert(result.compressed[0] == 0x02 or result.compressed[0] == 0x03);
        return result;
    }

    pub fn to_compressed(self: *const PublicKey) [compressed_public_key_bytes]u8 {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        assert(self.compressed.len == compressed_public_key_bytes);
        return self.compressed;
    }

    pub fn to_uncompressed(self: *const PublicKey) [uncompressed_public_key_bytes]u8 {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        const point = self.to_point();
        const out = point.toUncompressedSec1();
        assert(out[0] == 0x04);
        return out;
    }

    /// Computes Monad's 20-byte NodeId hash: `BLAKE3(compressed_33b)[0..20]`
    /// matching `<monad_secp::PubKey as monad_crypto::PubKey>::bytes()`.
    pub fn node_id_hash(self: *const PublicKey) NodeIdHash {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);

        var digest_full: [32]u8 = undefined;
        Blake3.hash(&self.compressed, &digest_full, .{ .key = null });

        var out: NodeIdHash = undefined;
        @memcpy(&out, digest_full[0..node_id_hash_bytes]);
        assert(out.len == node_id_hash_bytes);
        return out;
    }

    pub fn eql(self: *const PublicKey, other: *const PublicKey) bool {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        assert(other.compressed[0] == 0x02 or other.compressed[0] == 0x03);
        return std.mem.eql(u8, &self.compressed, &other.compressed);
    }

    pub fn verify(
        self: *const PublicKey,
        domain: SigningDomain,
        message: []const u8,
        sig: *const Signature,
    ) Error!void {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        const digest_bytes = domain.digest(message);
        assert(digest_bytes.len == 32);
        return self.verify_prehashed(&digest_bytes, sig);
    }

    pub fn verify_prehashed(
        self: *const PublicKey,
        digest_bytes: *const [32]u8,
        sig: *const Signature,
    ) Error!void {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        const parsed = try sig.validate_scalars();
        const z = reduce_32_to_scalar(digest_bytes);
        const s_inv = parsed.s.invert();
        const scalar_g = z.mul(s_inv);
        const scalar_q = parsed.r.mul(s_inv);

        const point = self.to_point();
        const result_point = Secp256k1.mulDoubleBasePublic(
            Secp256k1.basePoint,
            scalar_g.toBytes(.little),
            point,
            scalar_q.toBytes(.little),
            .little,
        ) catch return error.VerificationFailed;
        result_point.rejectIdentity() catch return error.VerificationFailed;

        const rx_bytes = result_point.affineCoordinates().x.toBytes(.big);
        const vr = reduce_32_to_scalar(&rx_bytes);
        assert(!vr.isZero() or !parsed.r.isZero());
        if (!parsed.r.equivalent(vr)) {
            return error.VerificationFailed;
        }
    }

    fn from_point(point: Secp256k1) PublicKey {
        const compressed = point.toCompressedSec1();
        assert(compressed[0] == 0x02 or compressed[0] == 0x03);
        assert(compressed.len == compressed_public_key_bytes);
        return .{ .compressed = compressed };
    }

    fn to_point(self: *const PublicKey) Secp256k1 {
        assert(self.compressed[0] == 0x02 or self.compressed[0] == 0x03);
        const point = Secp256k1.fromSec1(&self.compressed) catch unreachable;
        point.rejectIdentity() catch unreachable;
        return point;
    }
};

/// Validated non-zero secp256k1 private scalar (`1 <= d < n`).
pub const SecretKey = struct {
    bytes: [secret_key_bytes]u8,

    pub fn from_bytes(bytes: *const [secret_key_bytes]u8) Error!SecretKey {
        assert(bytes.len == secret_key_bytes);
        const scalar = Scalar.fromBytes(bytes.*, .big) catch return error.InvalidSecretKey;
        if (scalar.isZero()) {
            return error.InvalidSecretKey;
        }
        assert(!scalar.isZero());
        return .{ .bytes = bytes.* };
    }

    pub fn zeroize(self: *SecretKey) void {
        assert(self.bytes.len == secret_key_bytes);
        std.crypto.secureZero(u8, &self.bytes);
        assert(self.bytes[0] == 0);
    }
};

/// Secp256k1 key pair supporting ECDH and recoverable low-S ECDSA.
pub const KeyPair = struct {
    secret_key: SecretKey,
    public_key: PublicKey,

    pub fn from_secret_bytes(bytes: *const [secret_key_bytes]u8) Error!KeyPair {
        const secret_key = try SecretKey.from_bytes(bytes);
        const pub_point = Secp256k1.basePoint.mul(secret_key.bytes, .big) catch {
            return error.InvalidSecretKey;
        };
        pub_point.rejectIdentity() catch return error.InvalidSecretKey;
        const public_key = PublicKey.from_point(pub_point);
        assert(public_key.compressed[0] == 0x02 or public_key.compressed[0] == 0x03);
        assert(secret_key.bytes.len == secret_key_bytes);
        return .{
            .secret_key = secret_key,
            .public_key = public_key,
        };
    }

    /// Deterministically generates a valid key pair from any PRNG supporting `fill([]u8)`.
    pub fn generate(prng: anytype) KeyPair {
        const attempts_max: u32 = 1024;
        var attempt: u32 = 0;
        var raw: [secret_key_bytes]u8 = undefined;
        while (attempt < attempts_max) : (attempt += 1) {
            prng.fill(&raw);
            if (from_secret_bytes(&raw)) |kp| {
                std.crypto.secureZero(u8, &raw);
                assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
                return kp;
            } else |_| {}
        }
        unreachable;
    }

    pub fn zeroize(self: *KeyPair) void {
        assert(self.secret_key.bytes.len == secret_key_bytes);
        self.secret_key.zeroize();
        assert(self.secret_key.bytes[0] == 0);
    }

    /// Computes libsecp256k1 / `monad-secp` compatible ECDH shared secret:
    /// `SHA256(compressed_sec1(secret_key * peer_public))`.
    pub fn ecdh(self: *const KeyPair, peer_public: *const PublicKey) [32]u8 {
        const peer_point = peer_public.to_point();
        const shared_point = peer_point.mul(self.secret_key.bytes, .big) catch unreachable;
        shared_point.rejectIdentity() catch unreachable;

        var compressed = shared_point.toCompressedSec1();
        assert(compressed[0] == 0x02 or compressed[0] == 0x03);

        var out: [32]u8 = undefined;
        Sha256.hash(&compressed, &out, .{});
        std.crypto.secureZero(u8, &compressed);
        assert(out.len == 32);
        return out;
    }

    pub fn sign(self: *const KeyPair, domain: SigningDomain, message: []const u8) Signature {
        const digest_bytes = domain.digest(message);
        assert(digest_bytes.len == 32);
        const sig = self.sign_prehashed(&digest_bytes);
        assert(sig.recid <= 3);
        return sig;
    }

    /// Deterministic RFC 6979 (HMAC-SHA256) recoverable ECDSA with strict low-S normalization.
    pub fn sign_prehashed(self: *const KeyPair, digest_bytes: *const [32]u8) Signature {
        const d_scalar = Scalar.fromBytes(self.secret_key.bytes, .big) catch unreachable;
        const z_scalar = reduce_32_to_scalar(digest_bytes);

        var drbg = Rfc6979.init(&self.secret_key.bytes, digest_bytes);
        const attempts_max: u32 = 1024;
        var attempt: u32 = 0;
        while (attempt < attempts_max) : (attempt += 1) {
            const k_scalar = drbg.next_scalar();
            if (try_sign_with_nonce(d_scalar, z_scalar, k_scalar)) |sig| {
                assert(sig.recid <= 3);
                assert(std.mem.readInt(u256, &sig.s, .big) <= curve_order_n_half);
                return sig;
            }
        }
        unreachable;
    }
};

/// 65-byte recoverable secp256k1 signature `[r(32) || s(32) || recid(1)]` in low-S canonical form.
pub const Signature = struct {
    r: [32]u8,
    s: [32]u8,
    recid: u8,

    const ValidatedScalars = struct {
        r: Scalar,
        s: Scalar,
    };

    pub fn to_bytes(self: *const Signature) [signature_bytes]u8 {
        assert(self.recid <= 3);
        var out: [signature_bytes]u8 = undefined;
        @memcpy(out[0..32], &self.r);
        @memcpy(out[32..64], &self.s);
        out[64] = self.recid;
        assert(out[64] <= 3);
        return out;
    }

    /// Parses 65-byte `[r || s || recid]`, strictly enforcing `recid <= 3`,
    /// `1 <= r < n`, and canonical low-S `1 <= s <= n/2`.
    pub fn from_bytes(bytes: []const u8) Error!Signature {
        if (bytes.len != signature_bytes) {
            return error.InvalidSignatureLength;
        }
        const recid = bytes[64];
        if (recid > 3) {
            return error.InvalidRecoveryId;
        }

        const sig = Signature{
            .r = bytes[0..32].*,
            .s = bytes[32..64].*,
            .recid = recid,
        };
        _ = try sig.validate_scalars();
        assert(sig.recid <= 3);
        assert(std.mem.readInt(u256, &sig.s, .big) <= curve_order_n_half);
        return sig;
    }

    pub fn recover(
        self: *const Signature,
        domain: SigningDomain,
        message: []const u8,
    ) Error!PublicKey {
        assert(self.recid <= 3);
        const digest_bytes = domain.digest(message);
        assert(digest_bytes.len == 32);
        return self.recover_prehashed(&digest_bytes);
    }

    pub fn recover_prehashed(
        self: *const Signature,
        digest_bytes: *const [32]u8,
    ) Error!PublicKey {
        if (self.recid > 3) {
            return error.InvalidRecoveryId;
        }
        const parsed = try self.validate_scalars();

        const r_int = std.mem.readInt(u256, &self.r, .big);
        const x_int = if ((self.recid & 2) != 0)
            std.math.add(u256, r_int, curve_order_n) catch return error.RecoveryFailed
        else
            r_int;
        if (x_int >= field_order_p) {
            return error.RecoveryFailed;
        }

        var x_bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &x_bytes, x_int, .big);
        const x_fe = Fe.fromBytes(x_bytes, .big) catch return error.RecoveryFailed;
        const y_fe = Secp256k1.recoverY(x_fe, (self.recid & 1) != 0) catch {
            return error.RecoveryFailed;
        };
        const r_point = Secp256k1{ .x = x_fe, .y = y_fe, .z = Fe.one };

        const z_scalar = reduce_32_to_scalar(digest_bytes);
        const r_inv = parsed.r.invert();
        const scalar_g = r_inv.mul(z_scalar).neg();
        const scalar_r = r_inv.mul(parsed.s);

        const q_point = Secp256k1.mulDoubleBasePublic(
            Secp256k1.basePoint,
            scalar_g.toBytes(.little),
            r_point,
            scalar_r.toBytes(.little),
            .little,
        ) catch return error.RecoveryFailed;
        q_point.rejectIdentity() catch return error.RecoveryFailed;

        const pubkey = PublicKey.from_point(q_point);
        assert(pubkey.compressed[0] == 0x02 or pubkey.compressed[0] == 0x03);
        return pubkey;
    }

    fn validate_scalars(self: *const Signature) Error!ValidatedScalars {
        const r_scalar = Scalar.fromBytes(self.r, .big) catch return error.InvalidSignature;
        if (r_scalar.isZero()) {
            return error.InvalidSignature;
        }
        const s_scalar = Scalar.fromBytes(self.s, .big) catch return error.InvalidSignature;
        if (s_scalar.isZero()) {
            return error.InvalidSignature;
        }
        const s_int = std.mem.readInt(u256, &self.s, .big);
        if (s_int > curve_order_n_half) {
            return error.HighSSignature;
        }
        assert(!r_scalar.isZero());
        assert(!s_scalar.isZero());
        return .{ .r = r_scalar, .s = s_scalar };
    }
};

fn try_sign_with_nonce(d_scalar: Scalar, z_scalar: Scalar, k_scalar: Scalar) ?Signature {
    assert(!d_scalar.isZero());
    assert(!k_scalar.isZero());

    const r_point = Secp256k1.basePoint.mul(k_scalar.toBytes(.big), .big) catch return null;
    const affine = r_point.affineCoordinates();
    const rx_bytes = affine.x.toBytes(.big);
    const rx_int = std.mem.readInt(u256, &rx_bytes, .big);
    const overflow = rx_int >= curve_order_n;

    const r_scalar = reduce_32_to_scalar(&rx_bytes);
    if (r_scalar.isZero()) {
        return null;
    }

    const k_inv = k_scalar.invert();
    var s_scalar = k_inv.mul(z_scalar.add(r_scalar.mul(d_scalar)));
    if (s_scalar.isZero()) {
        return null;
    }

    var recid: u8 = @as(u8, @intFromBool(affine.y.isOdd())) |
        (@as(u8, @intFromBool(overflow)) << 1);
    const s_bytes_initial = s_scalar.toBytes(.big);
    const s_int = std.mem.readInt(u256, &s_bytes_initial, .big);
    if (s_int > curve_order_n_half) {
        s_scalar = s_scalar.neg();
        recid ^= 1;
    }

    return Signature{
        .r = r_scalar.toBytes(.big),
        .s = s_scalar.toBytes(.big),
        .recid = recid,
    };
}

fn reduce_32_to_scalar(bytes: *const [32]u8) Scalar {
    const val = std.mem.readInt(u256, bytes, .big);
    const reduced = if (val >= curve_order_n) val - curve_order_n else val;
    assert(reduced < curve_order_n);

    var reduced_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &reduced_bytes, reduced, .big);
    const scalar = Scalar.fromBytes(reduced_bytes, .big) catch unreachable;
    assert(std.mem.readInt(u256, &scalar.toBytes(.big), .big) == reduced);
    return scalar;
}

/// RFC 6979 deterministic nonce generator using HMAC-SHA256.
const Rfc6979 = struct {
    v: [32]u8,
    k: [32]u8,
    retry: bool,

    fn init(secret_bytes: *const [32]u8, digest_bytes: *const [32]u8) Rfc6979 {
        const reduced_h = reduce_32_to_scalar(digest_bytes).toBytes(.big);
        var state = Rfc6979{
            .v = [_]u8{0x01} ** 32,
            .k = [_]u8{0x00} ** 32,
            .retry = false,
        };

        var msg: [32 + 1 + 32 + 32]u8 = undefined;
        @memcpy(msg[0..32], &state.v);
        msg[32] = 0x00;
        @memcpy(msg[33..65], secret_bytes);
        @memcpy(msg[65..97], &reduced_h);

        HmacSha256.create(&state.k, &msg, &state.k);
        HmacSha256.create(&state.v, &state.v, &state.k);

        @memcpy(msg[0..32], &state.v);
        msg[32] = 0x01;
        HmacSha256.create(&state.k, &msg, &state.k);
        HmacSha256.create(&state.v, &state.v, &state.k);

        std.crypto.secureZero(u8, &msg);
        assert(!state.retry);
        assert(state.v.len == 32);
        return state;
    }

    fn next_scalar(self: *Rfc6979) Scalar {
        const iterations_max: u32 = 1024;
        var iter: u32 = 0;
        while (iter < iterations_max) : (iter += 1) {
            if (self.retry) {
                var buf: [33]u8 = undefined;
                @memcpy(buf[0..32], &self.v);
                buf[32] = 0x00;
                HmacSha256.create(&self.k, &buf, &self.k);
                HmacSha256.create(&self.v, &self.v, &self.k);
            }
            self.retry = true;
            HmacSha256.create(&self.v, &self.v, &self.k);

            if (Scalar.fromBytes(self.v, .big)) |candidate| {
                if (!candidate.isZero()) {
                    assert(!candidate.isZero());
                    assert(self.retry);
                    return candidate;
                }
            } else |_| {}
        }
        unreachable;
    }
};

fn decode_hex_fixed(comptime n: u32, hex: []const u8) [n]u8 {
    assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

test "pubkey compressed and uncompressed roundtrip and monad key vector" {
    const priv = decode_hex_fixed(
        32,
        "a22427226377cc867d51ad3f130af08ad13451de7160efa2b23076fd782de967",
    );
    const expected_pub = decode_hex_fixed(
        33,
        "0351177dde89242d9121d787a681bd2a0bd6013428a6b83e684a253815db96d8b3",
    );
    const kp = try KeyPair.from_secret_bytes(&priv);
    try std.testing.expectEqualSlices(u8, &expected_pub, &kp.public_key.to_compressed());

    const uncompressed = kp.public_key.to_uncompressed();
    try std.testing.expectEqual(@as(u8, 0x04), uncompressed[0]);

    const from_uncomp = try PublicKey.from_slice(&uncompressed);
    try std.testing.expect(kp.public_key.eql(&from_uncomp));

    const from_comp = try PublicKey.from_slice(&expected_pub);
    try std.testing.expect(kp.public_key.eql(&from_comp));

    // Reject identity and malformed keys.
    try std.testing.expectError(error.InvalidPublicKey, PublicKey.from_slice(&[_]u8{0x00}));
    try std.testing.expectError(error.InvalidPublicKey, PublicKey.from_slice(&[_]u8{0x02} ** 32));
}

test "secret key bounds reject zero and curve order" {
    const zero = [_]u8{0} ** 32;
    try std.testing.expectError(error.InvalidSecretKey, KeyPair.from_secret_bytes(&zero));

    var order_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &order_bytes, curve_order_n, .big);
    try std.testing.expectError(error.InvalidSecretKey, KeyPair.from_secret_bytes(&order_bytes));

    var order_minus_one: [32]u8 = undefined;
    std.mem.writeInt(u256, &order_minus_one, curve_order_n - 1, .big);
    _ = try KeyPair.from_secret_bytes(&order_minus_one);
}

test "node_id_hash matches blake3 of compressed 33-byte pubkey" {
    const priv = [_]u8{127} ** 32;
    const kp = try KeyPair.from_secret_bytes(&priv);
    const compressed = kp.public_key.to_compressed();

    var expected_full: [32]u8 = undefined;
    Blake3.hash(&compressed, &expected_full, .{ .key = null });

    const node_id = kp.public_key.node_id_hash();
    try std.testing.expectEqualSlices(u8, expected_full[0..20], &node_id);
}

test "ecdh is symmetric across key pairs" {
    const a_priv = decode_hex_fixed(
        32,
        "a22427226377cc867d51ad3f130af08ad13451de7160efa2b23076fd782de967",
    );
    const b_priv = decode_hex_fixed(
        32,
        "ea9f11f8dfb0ca08a8810f9ea39c3a6afb780859e8d8c7bc37b78e2f9b8d68d9",
    );
    const kp_a = try KeyPair.from_secret_bytes(&a_priv);
    const kp_b = try KeyPair.from_secret_bytes(&b_priv);

    const shared_ab = kp_a.ecdh(&kp_b.public_key);
    const shared_ba = kp_b.ecdh(&kp_a.public_key);
    try std.testing.expectEqualSlices(u8, &shared_ab, &shared_ba);
}

test "recoverable ecdsa sign recover verify roundtrip and domain separation" {
    const TestRng = struct {
        state: u64,
        pub fn fill(self: *@This(), out: []u8) void {
            assert(out.len > 0);
            for (out) |*byte| {
                self.state +%= 0x9e3779b97f4a7c15;
                var z = self.state;
                z = (z ^ (z >> 30)) *% 0xbf58476d1ce4e5b9;
                z = (z ^ (z >> 27)) *% 0x94d049bb133111eb;
                byte.* = @truncate(z ^ (z >> 31));
            }
            assert(self.state != 0);
        }
    };
    var prng = TestRng{ .state = 0xC0FFEE };
    const kp = KeyPair.generate(&prng);
    const msg = "raptorcast chunk header payload";

    const sig = kp.sign(.raptorcast_chunk, msg);
    const encoded = sig.to_bytes();
    const decoded = try Signature.from_bytes(&encoded);
    try std.testing.expectEqualSlices(u8, &encoded, &decoded.to_bytes());

    try kp.public_key.verify(.raptorcast_chunk, msg, &decoded);
    const recovered = try decoded.recover(.raptorcast_chunk, msg);
    try std.testing.expect(kp.public_key.eql(&recovered));

    // Wrong domain must fail verify and not recover the signer key.
    try std.testing.expectError(
        error.VerificationFailed,
        kp.public_key.verify(.raptorcast_app_message, msg, &decoded),
    );
    try std.testing.expectError(
        error.VerificationFailed,
        kp.public_key.verify(.name_record, msg, &decoded),
    );
    if (decoded.recover(.name_record, msg)) |wrong_pk| {
        try std.testing.expect(!kp.public_key.eql(&wrong_pk));
    } else |_| {}

    // Modified message must fail verify.
    try std.testing.expectError(
        error.VerificationFailed,
        kp.public_key.verify(.raptorcast_chunk, "tampered", &decoded),
    );
}

test "high-s malleable signature and bad lengths or recid are rejected" {
    const priv = [_]u8{127} ** 32;
    const kp = try KeyPair.from_secret_bytes(&priv);
    const sig = kp.sign(.name_record, "malleability test message");

    const s_int = std.mem.readInt(u256, &sig.s, .big);
    try std.testing.expect(s_int <= curve_order_n_half);

    // Construct malleable high-S signature (r, n - s, recid ^ 1).
    var malleable_bytes = sig.to_bytes();
    const s_high = curve_order_n - s_int;
    std.mem.writeInt(u256, malleable_bytes[32..64], s_high, .big);
    malleable_bytes[64] = sig.recid ^ 1;
    try std.testing.expectError(error.HighSSignature, Signature.from_bytes(&malleable_bytes));

    // Low-S exact boundary test: s == n/2 accepted, s == n/2 + 1 rejected.
    var boundary = [_]u8{0} ** 65;
    boundary[31] = 1;
    std.mem.writeInt(u256, boundary[32..64], curve_order_n_half, .big);
    _ = try Signature.from_bytes(&boundary);

    std.mem.writeInt(u256, boundary[32..64], curve_order_n_half + 1, .big);
    try std.testing.expectError(error.HighSSignature, Signature.from_bytes(&boundary));

    // Bad lengths and invalid recid.
    try std.testing.expectError(
        error.InvalidSignatureLength,
        Signature.from_bytes(boundary[0..64]),
    );
    var bad_recid = sig.to_bytes();
    bad_recid[64] = 4;
    try std.testing.expectError(error.InvalidRecoveryId, Signature.from_bytes(&bad_recid));
}
