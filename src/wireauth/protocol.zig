const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

const messages = @import("messages.zig");
const tai64 = @import("tai64.zig");

const Blake3 = std.crypto.hash.Blake3;
const Aegis128L = std.crypto.aead.aegis.Aegis128L;
const PublicKey = crypto.PublicKey;
const KeyPair = crypto.KeyPair;
const Tai64N = tai64.Tai64N;
const IpAddr = messages.IpAddr;
const HandshakeInitiation = messages.HandshakeInitiation;
const HandshakeResponse = messages.HandshakeResponse;
const CookieReply = messages.CookieReply;

pub const construction = "Noise_IKpsk2_secp256k1_AEGIS128L_BLAKE3";
pub const identifier = "authenticated udp v1 -- monad";
pub const label_mac1 = "mac1----";
pub const label_cookie = "cookie--";

pub const key_bytes: u32 = 16;
pub const hash_bytes: u32 = 32;
pub const psk_bytes: u32 = 32;

comptime {
    comptime_assert(Aegis128L.key_length == key_bytes);
    comptime_assert(Aegis128L.nonce_length == messages.nonce_bytes);
    comptime_assert(Aegis128L.tag_length == messages.cipher_tag_bytes);
    comptime_assert(Blake3.digest_length == hash_bytes);
    comptime_assert(Blake3.key_length == hash_bytes);
}

pub const Error = error{
    MacVerificationFailed,
    InvalidPublicKey,
    StaticKeyDecryptionFailed,
    TimestampDecryptionFailed,
    InvalidTimestamp,
    EmptyMessageDecryptionFailed,
    CookieDecryptionFailed,
    InvalidCookieMac,
};

pub const TransportKeys = struct {
    send_key: [key_bytes]u8,
    recv_key: [key_bytes]u8,

    pub fn zeroize(self: *TransportKeys) void {
        assert(self.send_key.len == key_bytes);
        std.crypto.secureZero(u8, &self.send_key);
        std.crypto.secureZero(u8, &self.recv_key);
        assert(self.send_key[0] == 0);
    }
};

pub const HandshakeState = struct {
    chaining_key: [hash_bytes]u8,
    hash: [hash_bytes]u8,
    ephemeral_private: ?KeyPair,
    remote_ephemeral: ?PublicKey,
    remote_static: ?PublicKey,
    sender_index: u32,
    receiver_index: u32,

    pub fn zeroize(self: *HandshakeState) void {
        assert(self.chaining_key.len == hash_bytes);
        std.crypto.secureZero(u8, &self.chaining_key);
        std.crypto.secureZero(u8, &self.hash);
        if (self.ephemeral_private) |*kp| {
            kp.zeroize();
        }
        assert(self.chaining_key[0] == 0);
    }
};

pub const InitResult = struct {
    message: HandshakeInitiation,
    state: HandshakeState,
};

pub const AcceptedInit = struct {
    state: HandshakeState,
    remote_static: PublicKey,
    timestamp: Tai64N,
};

pub const ResponseResult = struct {
    message: HandshakeResponse,
    transport_keys: TransportKeys,
};

pub fn hash_slices(slices: []const []const u8) [hash_bytes]u8 {
    assert(slices.len > 0);
    var hasher = Blake3.init(.{ .key = null });
    for (slices) |slice| {
        hasher.update(slice);
    }
    var out: [hash_bytes]u8 = undefined;
    hasher.final(&out);
    assert(out.len == hash_bytes);
    return out;
}

pub fn keyed_hash_slices(key: *const [hash_bytes]u8, slices: []const []const u8) [hash_bytes]u8 {
    assert(slices.len > 0);
    var hasher = Blake3.init(.{ .key = key.* });
    for (slices) |slice| {
        hasher.update(slice);
    }
    var out: [hash_bytes]u8 = undefined;
    hasher.final(&out);
    assert(out.len == hash_bytes);
    return out;
}

pub fn nonce_from_u64(counter: u64) [messages.nonce_bytes]u8 {
    var nonce = [_]u8{0} ** messages.nonce_bytes;
    std.mem.writeInt(u64, nonce[0..8], counter, .little);
    assert(std.mem.readInt(u64, nonce[0..8], .little) == counter);
    assert(std.mem.eql(u8, nonce[8..16], &([_]u8{0} ** 8)));
    return nonce;
}

pub fn encrypt_in_place(
    key: *const [key_bytes]u8,
    nonce: *const [messages.nonce_bytes]u8,
    data: []u8,
    ad: []const u8,
) [messages.cipher_tag_bytes]u8 {
    assert(key.len == key_bytes);
    var tag: [messages.cipher_tag_bytes]u8 = undefined;
    Aegis128L.encrypt(data, &tag, data, ad, nonce.*, key.*);
    assert(tag.len == messages.cipher_tag_bytes);
    return tag;
}

pub fn decrypt_in_place(
    key: *const [key_bytes]u8,
    nonce: *const [messages.nonce_bytes]u8,
    data: []u8,
    tag: *const [messages.cipher_tag_bytes]u8,
    ad: []const u8,
) Error!void {
    assert(key.len == key_bytes);
    assert(tag.len == messages.cipher_tag_bytes);
    Aegis128L.decrypt(data, data, tag.*, ad, nonce.*, key.*) catch {
        std.crypto.secureZero(u8, data);
        return error.MacVerificationFailed;
    };
}

pub fn compute_mac1(
    static_public: *const PublicKey,
    mac1_input: []const u8,
) [messages.mac_tag_bytes]u8 {
    assert(mac1_input.len > 0);
    const compressed = static_public.to_compressed();
    const mac_key = hash_slices(&.{ label_mac1, &compressed });
    const full = keyed_hash_slices(&mac_key, &.{mac1_input});
    var tag: [messages.mac_tag_bytes]u8 = undefined;
    @memcpy(&tag, full[0..messages.mac_tag_bytes]);
    assert(tag.len == messages.mac_tag_bytes);
    return tag;
}

/// Constant-time MAC1 verification (`DIV-005`).
pub fn verify_mac1(
    static_public: *const PublicKey,
    mac1_input: []const u8,
    tag: *const [messages.mac_tag_bytes]u8,
) Error!void {
    assert(mac1_input.len > 0);
    assert(tag.len == messages.mac_tag_bytes);
    const expected = compute_mac1(static_public, mac1_input);
    if (!std.crypto.timing_safe.eql([messages.mac_tag_bytes]u8, expected, tag.*)) {
        return error.MacVerificationFailed;
    }
}

pub fn compute_mac2(
    static_public: *const PublicKey,
    mac2_input: []const u8,
    cookie: *const [messages.cookie_bytes]u8,
) [messages.mac_tag_bytes]u8 {
    assert(mac2_input.len > 0);
    const compressed = static_public.to_compressed();
    const cookie_key = hash_slices(&.{ label_cookie, &compressed });
    const full = keyed_hash_slices(&cookie_key, &.{ mac2_input, cookie });
    var tag: [messages.mac_tag_bytes]u8 = undefined;
    @memcpy(&tag, full[0..messages.mac_tag_bytes]);
    assert(tag.len == messages.mac_tag_bytes);
    return tag;
}

/// Constant-time MAC2 verification (`DIV-005`).
pub fn verify_mac2(
    static_public: *const PublicKey,
    mac2_input: []const u8,
    cookie: *const [messages.cookie_bytes]u8,
    tag: *const [messages.mac_tag_bytes]u8,
) Error!void {
    assert(mac2_input.len > 0);
    assert(tag.len == messages.mac_tag_bytes);
    const expected = compute_mac2(static_public, mac2_input, cookie);
    if (!std.crypto.timing_safe.eql([messages.mac_tag_bytes]u8, expected, tag.*)) {
        return error.MacVerificationFailed;
    }
}

/// Generates cookie matching `MATCH-004`: `BLAKE3_keyed(secret, time_counter_le || ip_16b)[0..16]`.
pub fn generate_cookie(
    cookie_secret: *const [hash_bytes]u8,
    time_counter: u64,
    remote_ip: IpAddr,
) [messages.cookie_bytes]u8 {
    var counter_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter_bytes, time_counter, .little);
    const addr_bytes = remote_ip.to_16_bytes();
    assert(addr_bytes.len == 16);

    const full = keyed_hash_slices(cookie_secret, &.{ &counter_bytes, &addr_bytes });
    var cookie: [messages.cookie_bytes]u8 = undefined;
    @memcpy(&cookie, full[0..messages.cookie_bytes]);
    assert(cookie.len == messages.cookie_bytes);
    return cookie;
}

pub fn send_cookie_reply(
    nonce_secret: *const [hash_bytes]u8,
    nonce_counter: u128,
    responder_static_public: *const PublicKey,
    msg_sender_index: u32,
    msg_mac1: *const [messages.mac_tag_bytes]u8,
    cookie: *const [messages.cookie_bytes]u8,
) CookieReply {
    var counter_bytes: [16]u8 = undefined;
    std.mem.writeInt(u128, &counter_bytes, nonce_counter, .little);
    const nonce_hash = keyed_hash_slices(nonce_secret, &.{&counter_bytes});
    assert(nonce_hash.len == hash_bytes);

    var reply = CookieReply{
        .receiver_index = msg_sender_index,
        .nonce = nonce_hash[0..messages.nonce_bytes].*,
        .encrypted_cookie = cookie.*,
    };

    const compressed = responder_static_public.to_compressed();
    const temp_key = hash_slices(&.{ label_cookie, &compressed });
    const aead_key: [key_bytes]u8 = temp_key[0..key_bytes].*;
    reply.encrypted_cookie_tag = encrypt_in_place(
        &aead_key,
        &reply.nonce,
        &reply.encrypted_cookie,
        msg_mac1,
    );
    assert(reply.message_type == messages.type_cookie_reply);
    return reply;
}

pub fn accept_cookie_reply(
    responder_static_public: *const PublicKey,
    reply: *const CookieReply,
    msg_mac1: *const [messages.mac_tag_bytes]u8,
) Error![messages.cookie_bytes]u8 {
    assert(reply.message_type == messages.type_cookie_reply);
    const compressed = responder_static_public.to_compressed();
    const temp_key = hash_slices(&.{ label_cookie, &compressed });
    const aead_key: [key_bytes]u8 = temp_key[0..key_bytes].*;

    var plaintext = reply.encrypted_cookie;
    decrypt_in_place(
        &aead_key,
        &reply.nonce,
        &plaintext,
        &reply.encrypted_cookie_tag,
        msg_mac1,
    ) catch return error.CookieDecryptionFailed;
    assert(plaintext.len == messages.cookie_bytes);
    return plaintext;
}

pub fn verify_cookie(
    cookie_secret: *const [hash_bytes]u8,
    time_counter: u64,
    remote_ip: IpAddr,
    static_public: *const PublicKey,
    mac2_input: []const u8,
    mac2_tag: *const [messages.mac_tag_bytes]u8,
) Error!void {
    assert(mac2_input.len > 0);
    const expected_cookie = generate_cookie(cookie_secret, time_counter, remote_ip);
    assert(expected_cookie.len == messages.cookie_bytes);
    verify_mac2(static_public, mac2_input, &expected_cookie, mac2_tag) catch {
        return error.InvalidCookieMac;
    };
}

/// Derives transport send/recv keys (`t2`/`t3` per `MATCH-004`).
pub fn derive_transport_keys(
    chaining_key: *const [hash_bytes]u8,
    is_initiator: bool,
) TransportKeys {
    const empty: []const u8 = &.{};
    var temp1 = keyed_hash_slices(chaining_key, &.{empty});
    var temp2 = keyed_hash_slices(&temp1, &.{&[_]u8{0x01}});
    var temp3 = keyed_hash_slices(&temp1, &.{ &temp2, &[_]u8{0x02} });
    defer {
        std.crypto.secureZero(u8, &temp1);
        std.crypto.secureZero(u8, &temp2);
        std.crypto.secureZero(u8, &temp3);
    }

    const keys = if (is_initiator) TransportKeys{
        .send_key = temp2[0..key_bytes].*,
        .recv_key = temp3[0..key_bytes].*,
    } else TransportKeys{
        .send_key = temp3[0..key_bytes].*,
        .recv_key = temp2[0..key_bytes].*,
    };
    assert(keys.send_key.len == key_bytes);
    assert(keys.recv_key.len == key_bytes);
    return keys;
}

pub fn send_handshake_init(
    prng: *stdx.Prng,
    timestamp: Tai64N,
    local_session_index: u32,
    initiator_static: *const KeyPair,
    responder_static_public: *const PublicKey,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) InitResult {
    assert(timestamp.nanoseconds < tai64.nanos_per_second);
    const ephemeral = KeyPair.generate(prng);
    const result = send_handshake_init_with_ephemeral(
        &ephemeral,
        timestamp,
        local_session_index,
        initiator_static,
        responder_static_public,
        stored_cookie,
    );
    assert(result.message.sender_index == local_session_index);
    return result;
}

pub fn send_handshake_init_with_ephemeral(
    ephemeral: *const KeyPair,
    timestamp: Tai64N,
    local_session_index: u32,
    initiator_static: *const KeyPair,
    responder_static_public: *const PublicKey,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) InitResult {
    assert(timestamp.nanoseconds < tai64.nanos_per_second);
    const responder_pub_bytes = responder_static_public.to_compressed();
    const zero_nonce = nonce_from_u64(0);

    var state = init_noise_state(&responder_pub_bytes, local_session_index, ephemeral.*);
    var msg = HandshakeInitiation{
        .sender_index = local_session_index,
        .ephemeral_public = ephemeral.public_key.to_compressed(),
    };

    state.hash = hash_slices(&.{ &state.hash, &msg.ephemeral_public });
    kdf1(&state.chaining_key, &msg.ephemeral_public);

    var ecdh_es = ephemeral.ecdh(responder_static_public);
    var static_key = kdf2(&state.chaining_key, &ecdh_es);
    std.crypto.secureZero(u8, &ecdh_es);

    msg.encrypted_static = initiator_static.public_key.to_compressed();
    msg.encrypted_static_tag = encrypt_in_place(
        &static_key,
        &zero_nonce,
        &msg.encrypted_static,
        &state.hash,
    );
    std.crypto.secureZero(u8, &static_key);
    state.hash = hash_slices(&.{ &state.hash, &msg.encrypted_static, &msg.encrypted_static_tag });

    var ecdh_ss = initiator_static.ecdh(responder_static_public);
    var ts_key = kdf2(&state.chaining_key, &ecdh_ss);
    std.crypto.secureZero(u8, &ecdh_ss);

    msg.encrypted_timestamp = timestamp.to_bytes();
    msg.encrypted_timestamp_tag = encrypt_in_place(
        &ts_key,
        &zero_nonce,
        &msg.encrypted_timestamp,
        &state.hash,
    );
    std.crypto.secureZero(u8, &ts_key);
    state.hash = hash_slices(
        &.{ &state.hash, &msg.encrypted_timestamp, &msg.encrypted_timestamp_tag },
    );

    attach_init_macs(&msg, responder_static_public, stored_cookie);
    assert(msg.message_type == messages.type_handshake_initiation);
    return .{ .message = msg, .state = state };
}

pub fn accept_handshake_init(
    responder_static: *const KeyPair,
    msg: *const HandshakeInitiation,
) Error!AcceptedInit {
    assert(msg.message_type == messages.type_handshake_initiation);
    const responder_pub_bytes = responder_static.public_key.to_compressed();
    const zero_nonce = nonce_from_u64(0);

    var state = init_noise_state(&responder_pub_bytes, 0, null);
    state.hash = hash_slices(&.{ &state.hash, &msg.ephemeral_public });
    const remote_ephemeral = PublicKey.from_compressed(&msg.ephemeral_public) catch {
        return error.InvalidPublicKey;
    };
    state.remote_ephemeral = remote_ephemeral;
    state.receiver_index = msg.sender_index;
    kdf1(&state.chaining_key, &msg.ephemeral_public);

    var ecdh_es = responder_static.ecdh(&remote_ephemeral);
    var static_key = kdf2(&state.chaining_key, &ecdh_es);
    std.crypto.secureZero(u8, &ecdh_es);

    const static_ad = state.hash;
    state.hash = hash_slices(&.{ &state.hash, &msg.encrypted_static, &msg.encrypted_static_tag });
    var decrypted_static = msg.encrypted_static;
    decrypt_in_place(
        &static_key,
        &zero_nonce,
        &decrypted_static,
        &msg.encrypted_static_tag,
        &static_ad,
    ) catch {
        std.crypto.secureZero(u8, &static_key);
        return error.StaticKeyDecryptionFailed;
    };
    std.crypto.secureZero(u8, &static_key);

    const remote_static = PublicKey.from_compressed(&decrypted_static) catch {
        return error.InvalidPublicKey;
    };
    state.remote_static = remote_static;

    var ecdh_ss = responder_static.ecdh(&remote_static);
    var ts_key = kdf2(&state.chaining_key, &ecdh_ss);
    std.crypto.secureZero(u8, &ecdh_ss);

    const ts_ad = state.hash;
    state.hash = hash_slices(
        &.{ &state.hash, &msg.encrypted_timestamp, &msg.encrypted_timestamp_tag },
    );
    var decrypted_ts = msg.encrypted_timestamp;
    decrypt_in_place(
        &ts_key,
        &zero_nonce,
        &decrypted_ts,
        &msg.encrypted_timestamp_tag,
        &ts_ad,
    ) catch {
        std.crypto.secureZero(u8, &ts_key);
        return error.TimestampDecryptionFailed;
    };
    std.crypto.secureZero(u8, &ts_key);

    const timestamp = Tai64N.from_bytes(&decrypted_ts) catch return error.InvalidTimestamp;
    assert(timestamp.nanoseconds < tai64.nanos_per_second);
    return .{
        .state = state,
        .remote_static = remote_static,
        .timestamp = timestamp,
    };
}

pub fn send_handshake_response(
    prng: *stdx.Prng,
    local_session_index: u32,
    state: *HandshakeState,
    psk: *const [psk_bytes]u8,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) ResponseResult {
    assert(state.remote_static != null);
    const ephemeral = KeyPair.generate(prng);
    const result = send_handshake_response_with_ephemeral(
        &ephemeral,
        local_session_index,
        state,
        psk,
        stored_cookie,
    );
    assert(result.message.sender_index == local_session_index);
    return result;
}

pub fn send_handshake_response_with_ephemeral(
    ephemeral: *const KeyPair,
    local_session_index: u32,
    state: *HandshakeState,
    psk: *const [psk_bytes]u8,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) ResponseResult {
    const initiator_static_public = state.remote_static.?;
    const remote_ephemeral = state.remote_ephemeral.?;
    assert(state.remote_static != null);

    state.sender_index = local_session_index;
    var msg = HandshakeResponse{
        .sender_index = local_session_index,
        .receiver_index = state.receiver_index,
        .ephemeral_public = ephemeral.public_key.to_compressed(),
    };

    state.hash = hash_slices(&.{ &state.hash, &msg.ephemeral_public });
    kdf1(&state.chaining_key, &msg.ephemeral_public);

    var ecdh_ee = ephemeral.ecdh(&remote_ephemeral);
    kdf1(&state.chaining_key, &ecdh_ee);
    std.crypto.secureZero(u8, &ecdh_ee);

    var ecdh_se = ephemeral.ecdh(&initiator_static_public);
    kdf1(&state.chaining_key, &ecdh_se);
    std.crypto.secureZero(u8, &ecdh_se);

    var psk_out = kdf3(&state.chaining_key, psk);
    state.hash = hash_slices(&.{ &state.hash, &psk_out.tau });

    const zero_nonce = nonce_from_u64(0);
    var empty: [0]u8 = .{};
    msg.encrypted_nothing_tag = encrypt_in_place(&psk_out.key, &zero_nonce, &empty, &state.hash);
    std.crypto.secureZero(u8, &psk_out.tau);
    std.crypto.secureZero(u8, &psk_out.key);
    state.hash = hash_slices(&.{ &state.hash, &msg.encrypted_nothing_tag });

    attach_response_macs(&msg, &initiator_static_public, stored_cookie);
    assert(msg.message_type == messages.type_handshake_response);
    return .{
        .message = msg,
        .transport_keys = derive_transport_keys(&state.chaining_key, false),
    };
}

pub fn accept_handshake_response(
    initiator_static: *const KeyPair,
    initiator_ephemeral: *const KeyPair,
    init_hash: *const [hash_bytes]u8,
    init_chaining_key: *const [hash_bytes]u8,
    msg: *const HandshakeResponse,
    psk: *const [psk_bytes]u8,
) Error!TransportKeys {
    assert(msg.message_type == messages.type_handshake_response);
    const remote_ephemeral = PublicKey.from_compressed(&msg.ephemeral_public) catch {
        return error.InvalidPublicKey;
    };

    var handshake_hash = hash_slices(&.{ init_hash, &msg.ephemeral_public });
    var chaining_key = init_chaining_key.*;
    defer std.crypto.secureZero(u8, &chaining_key);

    kdf1(&chaining_key, &msg.ephemeral_public);

    var ecdh_ee = initiator_ephemeral.ecdh(&remote_ephemeral);
    kdf1(&chaining_key, &ecdh_ee);
    std.crypto.secureZero(u8, &ecdh_ee);

    var ecdh_se = initiator_static.ecdh(&remote_ephemeral);
    kdf1(&chaining_key, &ecdh_se);
    std.crypto.secureZero(u8, &ecdh_se);

    var psk_out = kdf3(&chaining_key, psk);
    defer {
        std.crypto.secureZero(u8, &psk_out.tau);
        std.crypto.secureZero(u8, &psk_out.key);
    }
    handshake_hash = hash_slices(&.{ &handshake_hash, &psk_out.tau });

    const zero_nonce = nonce_from_u64(0);
    var empty: [0]u8 = .{};
    decrypt_in_place(
        &psk_out.key,
        &zero_nonce,
        &empty,
        &msg.encrypted_nothing_tag,
        &handshake_hash,
    ) catch return error.EmptyMessageDecryptionFailed;

    const keys = derive_transport_keys(&chaining_key, true);
    assert(keys.send_key.len == key_bytes);
    return keys;
}

fn init_noise_state(
    responder_pub_bytes: *const [messages.public_key_bytes]u8,
    sender_index: u32,
    ephemeral_private: ?KeyPair,
) HandshakeState {
    assert(responder_pub_bytes[0] == 0x02 or responder_pub_bytes[0] == 0x03);
    const ck = hash_slices(&.{construction});
    const hash_ck_id = hash_slices(&.{ &ck, identifier });
    const h = hash_slices(&.{ &hash_ck_id, responder_pub_bytes });
    assert(ck.len == hash_bytes);
    return .{
        .chaining_key = ck,
        .hash = h,
        .ephemeral_private = ephemeral_private,
        .remote_ephemeral = null,
        .remote_static = null,
        .sender_index = sender_index,
        .receiver_index = 0,
    };
}

fn kdf1(chaining_key: *[hash_bytes]u8, input: []const u8) void {
    assert(input.len > 0);
    var temp = keyed_hash_slices(chaining_key, &.{input});
    chaining_key.* = keyed_hash_slices(&temp, &.{&[_]u8{0x01}});
    std.crypto.secureZero(u8, &temp);
    assert(chaining_key.len == hash_bytes);
}

fn kdf2(chaining_key: *[hash_bytes]u8, input: []const u8) [key_bytes]u8 {
    assert(input.len > 0);
    var temp = keyed_hash_slices(chaining_key, &.{input});
    chaining_key.* = keyed_hash_slices(&temp, &.{&[_]u8{0x01}});
    var key_full = keyed_hash_slices(&temp, &.{ chaining_key, &[_]u8{0x02} });
    const out: [key_bytes]u8 = key_full[0..key_bytes].*;
    std.crypto.secureZero(u8, &temp);
    std.crypto.secureZero(u8, &key_full);
    assert(out.len == key_bytes);
    return out;
}

const Kdf3Result = struct {
    tau: [hash_bytes]u8,
    key: [key_bytes]u8,
};

fn kdf3(chaining_key: *[hash_bytes]u8, input: []const u8) Kdf3Result {
    assert(input.len == psk_bytes);
    var temp = keyed_hash_slices(chaining_key, &.{input});
    chaining_key.* = keyed_hash_slices(&temp, &.{&[_]u8{0x01}});
    const tau = keyed_hash_slices(&temp, &.{ chaining_key, &[_]u8{0x02} });
    var key_full = keyed_hash_slices(&temp, &.{ &tau, &[_]u8{0x03} });
    const out = Kdf3Result{
        .tau = tau,
        .key = key_full[0..key_bytes].*,
    };
    std.crypto.secureZero(u8, &temp);
    std.crypto.secureZero(u8, &key_full);
    assert(out.key.len == key_bytes);
    return out;
}

fn attach_init_macs(
    msg: *HandshakeInitiation,
    responder_static_public: *const PublicKey,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) void {
    assert(msg.message_type == messages.type_handshake_initiation);
    var wire: [messages.handshake_initiation_bytes]u8 = undefined;
    msg.encode(&wire);
    msg.mac1 = compute_mac1(
        responder_static_public,
        wire[0..messages.handshake_initiation_mac1_offset],
    );
    if (stored_cookie) |cookie| {
        @memcpy(wire[118..134], &msg.mac1);
        msg.mac2 = compute_mac2(
            responder_static_public,
            wire[0..messages.handshake_initiation_mac2_offset],
            cookie,
        );
    }
    assert(wire[0] == messages.type_handshake_initiation);
}

fn attach_response_macs(
    msg: *HandshakeResponse,
    initiator_static_public: *const PublicKey,
    stored_cookie: ?*const [messages.cookie_bytes]u8,
) void {
    assert(msg.message_type == messages.type_handshake_response);
    var wire: [messages.handshake_response_bytes]u8 = undefined;
    msg.encode(&wire);
    msg.mac1 = compute_mac1(
        initiator_static_public,
        wire[0..messages.handshake_response_mac1_offset],
    );
    if (stored_cookie) |cookie| {
        @memcpy(wire[61..77], &msg.mac1);
        msg.mac2 = compute_mac2(
            initiator_static_public,
            wire[0..messages.handshake_response_mac2_offset],
            cookie,
        );
    }
    assert(wire[0] == messages.type_handshake_response);
}

fn decode_hex(comptime n: u32, hex: []const u8) [n]u8 {
    assert(hex.len == n * 2);
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    assert(out.len == n);
    return out;
}

test "MATCH-004 golden vector complete_handshake_trace from monad-wireauth" {
    // Source: monad-wireauth/src/protocol/snapshots/
    // monad_wireauth__protocol__handshake__tests__complete_handshake_trace.snap
    const init_priv = decode_hex(
        32,
        "a22427226377cc867d51ad3f130af08ad13451de7160efa2b23076fd782de967",
    );
    const resp_priv = decode_hex(
        32,
        "ea9f11f8dfb0ca08a8810f9ea39c3a6afb780859e8d8c7bc37b78e2f9b8d68d9",
    );
    const init_kp = try KeyPair.from_secret_bytes(&init_priv);
    const resp_kp = try KeyPair.from_secret_bytes(&resp_priv);

    const expected_init_pub = decode_hex(
        33,
        "0351177dde89242d9121d787a681bd2a0bd6013428a6b83e684a253815db96d8b3",
    );
    const expected_resp_pub = decode_hex(
        33,
        "035b0ef8c9bd756af433edc3129975888f6f18b8185b2afbaabc8bb3029a00cf81",
    );
    try std.testing.expectEqualSlices(u8, &expected_init_pub, &init_kp.public_key.to_compressed());
    try std.testing.expectEqualSlices(u8, &expected_resp_pub, &resp_kp.public_key.to_compressed());

    const init_raw = decode_hex(
        150,
        "010000006400000002f8112234026e68b1e4d1565540d7b791ced1b64c5f3052" ++
            "5cbe14f21dd7aa8c7867edd9f17422725dee2667cf726d0ed50f398048d01fe5" ++
            "72838c93b934e8be07a7ff68535b15d42f2107b9acf8061b904542b61ddd9d79" ++
            "5c8edecef3345508b3270675521141d54ce2d824f23c27a87935cca82c9284c1" ++
            "3b7d569957c400000000000000000000000000000000",
    );
    const init_msg = try HandshakeInitiation.decode(&init_raw);
    try std.testing.expectEqual(@as(u32, 100), init_msg.sender_index);

    // Constant-time MAC1 verification against responder static public key.
    try verify_mac1(
        &resp_kp.public_key,
        init_raw[0..messages.handshake_initiation_mac1_offset],
        &init_msg.mac1,
    );

    // Decrypt Noise IKpsk2 initiation: verifies ECDH(es), ECDH(ss), BLAKE3, AEGIS-128L, Tai64N.
    const accepted = try accept_handshake_init(&resp_kp, &init_msg);
    try std.testing.expect(accepted.remote_static.eql(&init_kp.public_key));
    const expected_ts = Tai64N.from_unix_secs(1_700_000_000, 0);
    try std.testing.expectEqual(expected_ts.seconds, accepted.timestamp.seconds);
    try std.testing.expectEqual(expected_ts.nanoseconds, accepted.timestamp.nanoseconds);

    // Re-encoding must match the golden bytes bit-for-bit.
    var reencoded_init: [messages.handshake_initiation_bytes]u8 = undefined;
    init_msg.encode(&reencoded_init);
    try std.testing.expectEqualSlices(u8, &init_raw, &reencoded_init);

    // Verify golden HandshakeResponse decoding and MAC1.
    const resp_raw = decode_hex(
        93,
        "02000000c80000006400000003c48b53afac0d2d5169cd6848f03f67a21db6f5" ++
            "06f8b8fc2dbef2552b6a7dc111c8829fbc22114e65bf26be96959d83a7797408" ++
            "dbb8ddfede5c1b4c795a3c4ef400000000000000000000000000000000",
    );
    const resp_msg = try HandshakeResponse.decode(&resp_raw);
    try std.testing.expectEqual(@as(u32, 200), resp_msg.sender_index);
    try std.testing.expectEqual(@as(u32, 100), resp_msg.receiver_index);
    try verify_mac1(
        &init_kp.public_key,
        resp_raw[0..messages.handshake_response_mac1_offset],
        &resp_msg.mac1,
    );
}

test "MATCH-004 golden vector cookie_handshake_trace from monad-wireauth" {
    // Source: monad-wireauth/src/protocol/snapshots/
    // monad_wireauth__protocol__handshake__tests__cookie_handshake_trace.snap
    const cookie_secret = [_]u8{0x77} ** 32;
    const expected_cookie = decode_hex(16, "7f71f27fd33b141e621634a30897cc1c");
    const ip = IpAddr.from_v4(.{ 192, 168, 1, 1 });

    const cookie = generate_cookie(&cookie_secret, 42, ip);
    try std.testing.expectEqualSlices(u8, &expected_cookie, &cookie);

    // Verify full cookie reply roundtrip and wire size against golden MAC1/MAC2.
    var prng = stdx.Prng.from_seed(43);
    const responder_kp = KeyPair.generate(&prng);
    const msg_mac1 = decode_hex(16, "2e9cdafbc5021053b947a9858ea7a63f");
    const reply = send_cookie_reply(
        &cookie_secret,
        1234,
        &responder_kp.public_key,
        101,
        &msg_mac1,
        &cookie,
    );

    const expected_nonce = decode_hex(16, "e18475b5c5b8d03d7294feb1f37c8823");
    try std.testing.expectEqualSlices(u8, &expected_nonce, &reply.nonce);

    const decrypted = try accept_cookie_reply(&responder_kp.public_key, &reply, &msg_mac1);
    try std.testing.expectEqualSlices(u8, &expected_cookie, &decrypted);

    // Wrong MAC1 fails cookie decryption.
    const wrong_mac1 = [_]u8{0xFF} ** 16;
    try std.testing.expectError(
        error.CookieDecryptionFailed,
        accept_cookie_reply(&responder_kp.public_key, &reply, &wrong_mac1),
    );
}

test "full noise ikpsk2 handshake roundtrip with cookie and transport encryption" {
    var prng = stdx.Prng.from_seed(2026);
    const init_kp = KeyPair.generate(&prng);
    const resp_kp = KeyPair.generate(&prng);
    const psk = [_]u8{0x5A} ** 32;
    const cookie_secret = [_]u8{0x77} ** 32;
    const peer_ip = IpAddr.from_v4(.{ 10, 0, 0, 1 });
    const cookie = generate_cookie(&cookie_secret, 7, peer_ip);

    const ts = Tai64N.from_unix_secs(1_700_000_123, 456_789_000);
    const init_res = send_handshake_init(
        &prng,
        ts,
        100,
        &init_kp,
        &resp_kp.public_key,
        &cookie,
    );

    var init_wire: [messages.handshake_initiation_bytes]u8 = undefined;
    init_res.message.encode(&init_wire);
    try verify_mac1(
        &resp_kp.public_key,
        init_wire[0..messages.handshake_initiation_mac1_offset],
        &init_res.message.mac1,
    );
    try verify_cookie(
        &cookie_secret,
        7,
        peer_ip,
        &resp_kp.public_key,
        init_wire[0..messages.handshake_initiation_mac2_offset],
        &init_res.message.mac2,
    );

    var accepted = try accept_handshake_init(&resp_kp, &init_res.message);
    try std.testing.expect(accepted.remote_static.eql(&init_kp.public_key));

    const resp_res = send_handshake_response(&prng, 200, &accepted.state, &psk, &cookie);
    var resp_wire: [messages.handshake_response_bytes]u8 = undefined;
    resp_res.message.encode(&resp_wire);
    try verify_mac1(
        &init_kp.public_key,
        resp_wire[0..messages.handshake_response_mac1_offset],
        &resp_res.message.mac1,
    );
    try verify_cookie(
        &cookie_secret,
        7,
        peer_ip,
        &init_kp.public_key,
        resp_wire[0..messages.handshake_response_mac2_offset],
        &resp_res.message.mac2,
    );

    const init_keys = try accept_handshake_response(
        &init_kp,
        &init_res.state.ephemeral_private.?,
        &init_res.state.hash,
        &init_res.state.chaining_key,
        &resp_res.message,
        &psk,
    );

    try std.testing.expectEqualSlices(u8, &init_keys.send_key, &resp_res.transport_keys.recv_key);
    try std.testing.expectEqualSlices(u8, &init_keys.recv_key, &resp_res.transport_keys.send_key);

    // Transport encryption roundtrip.
    var payload = "Hello, WireAuth AEGIS-128L!".*;
    const original = payload;
    const nonce = nonce_from_u64(1);
    const tag = encrypt_in_place(&init_keys.send_key, &nonce, &payload, &.{});
    try std.testing.expect(!std.mem.eql(u8, &original, &payload));
    try decrypt_in_place(&resp_res.transport_keys.recv_key, &nonce, &payload, &tag, &.{});
    try std.testing.expectEqualSlices(u8, &original, &payload);
}
