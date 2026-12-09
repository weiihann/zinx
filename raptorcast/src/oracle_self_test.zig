const std = @import("std");
const stdx = @import("stdx");
const testing = @import("testing");
const merkle = @import("merkle");
const leanudp = @import("leanudp");
const raptor = @import("raptor");
const crypto = @import("crypto");
const wireauth = @import("wireauth");
const raptorcast = @import("raptorcast");
const assert = stdx.assert;
const OracleClient = testing.OracleClient;

pub fn main(init: std.process.Init) !void {
    const oracle_path = "raptorcast/tools/oracle/target/release/zinx-oracle";
    var client: OracleClient = undefined;
    try client.spawn(init.io, oracle_path);

    var response_buf: [64 * 1024]u8 = undefined;
    try verify_ping(&client, &response_buf);
    try verify_raptor_params_differential(&client, &response_buf);
    try verify_raptor_codec_differential(&client, &response_buf);
    try verify_merkle_differential(&client, &response_buf);
    try verify_leanudp_differential(&client, &response_buf);
    try verify_secp256k1_differential(&client, &response_buf);
    try verify_wireauth_live_interop(&client, &response_buf);
    try verify_chacha_shuffle_differential(&client, &response_buf);
    try verify_raptor_zig_to_rust_decode(&client, &response_buf);
    try verify_leanudp_zig_to_rust_decode(&client, &response_buf);
    try verify_raptorcast_v0_v1_packets_differential(&client, &response_buf);

    try client.close();
    assert(client.requests_count >= 25);
    std.debug.print(
        "oracle-self-test: OK ({d} live Rust differential RPCs verified)\n",
        .{client.requests_count},
    );
}

fn verify_ping(client: *OracleClient, buf: []u8) !void {
    const payload = "zinx-raptorcast-oracle-ping";
    const resp = try client.call(.ping, payload, buf);
    assert(resp.status == .ok);
    assert(resp.payload_len == payload.len);
    if (!std.mem.eql(u8, buf[0..resp.payload_len], payload)) return error.PingMismatch;
}

fn verify_raptor_params_differential(client: *OracleClient, buf: []u8) !void {
    const ks = [_]u16{ 1, 2, 3, 4, 5, 17, 64, 100, 1024, 4096, 8192 };
    for (ks) |k| {
        var req: [2]u8 = undefined;
        std.mem.writeInt(u16, &req, k, .little);
        const resp = try client.call(.raptor_params, &req, buf);
        assert(resp.status == .ok);
        assert(resp.payload_len == 12);

        const zig_p = try raptor.CodeParameters.init(k);
        if (zig_p.num_source_symbols != std.mem.readInt(u16, buf[0..2], .little)) {
            return error.RaptorKDiff;
        }
        if (zig_p.num_ldpc_symbols != std.mem.readInt(u16, buf[2..4], .little)) {
            return error.RaptorSDiff;
        }
        if (zig_p.num_half_symbols != std.mem.readInt(u16, buf[4..6], .little)) {
            return error.RaptorHDiff;
        }
        if (zig_p.num_intermediate_symbols != std.mem.readInt(u16, buf[6..8], .little)) {
            return error.RaptorLDiff;
        }
        if (zig_p.num_intermediate_symbols_prime != std.mem.readInt(u16, buf[8..10], .little)) {
            return error.RaptorLPrimeDiff;
        }
        if (zig_p.systematic_index != std.mem.readInt(u16, buf[10..12], .little)) {
            return error.RaptorJDiff;
        }
    }
}

fn verify_raptor_codec_differential(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x52415054);
    const cases = [_]struct { src_len: u32, sym_len: u16, esi_count: u16 }{
        .{ .src_len = 29, .sym_len = 32, .esi_count = 6 },
        .{ .src_len = 64, .sym_len = 32, .esi_count = 8 },
        .{ .src_len = 90, .sym_len = 32, .esi_count = 10 },
        .{ .src_len = 317, .sym_len = 32, .esi_count = 20 },
    };
    var backing: [512 * 1024]u8 align(16) = undefined;
    for (cases) |c| {
        try verify_raptor_case(client, buf, &prng, &backing, c.src_len, c.sym_len, c.esi_count);
    }
}

fn verify_raptor_case(
    client: *OracleClient,
    buf: []u8,
    prng: *stdx.Prng,
    backing: []u8,
    src_len: u32,
    sym_len: u16,
    esi_count: u16,
) !void {
    assert(src_len <= 1024);
    assert(esi_count <= 32);
    var src: [1024]u8 = undefined;
    prng.fill(src[0..src_len]);

    var enc_req: [2048]u8 = undefined;
    std.mem.writeInt(u16, enc_req[0..2], sym_len, .little);
    std.mem.writeInt(u32, enc_req[2..6], src_len, .little);
    @memcpy(enc_req[6 .. 6 + src_len], src[0..src_len]);
    const count_off: usize = 6 + src_len;
    std.mem.writeInt(u16, enc_req[count_off..][0..2], esi_count, .little);
    var i: u16 = 0;
    while (i < esi_count) : (i += 1) {
        const esi: u16 = i * 3 + 7;
        std.mem.writeInt(u16, enc_req[count_off + 2 + (@as(usize, i) * 2) ..][0..2], esi, .little);
    }
    const req_len = count_off + 2 + (@as(usize, esi_count) * 2);
    const enc_resp = try client.call(.raptor_encode, enc_req[0..req_len], buf);
    assert(enc_resp.status == .ok);

    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    var zig_enc: raptor.Encoder = undefined;
    try zig_enc.init(static_alloc.allocator(), .{
        .source_data = src[0..src_len],
        .symbol_len = sym_len,
    });
    const k: u16 = @intCast(zig_enc.num_source_symbols());
    assert(k == std.mem.readInt(u16, buf[0..2], .little));

    var zig_dec: raptor.ManagedDecoder = undefined;
    try zig_dec.init(static_alloc.allocator(), .{
        .num_source_symbols = k,
        .encoded_symbol_capacity = esi_count + 4,
        .symbol_len = sym_len,
    });
    static_alloc.seal();

    var sym_buf: [64]u8 = undefined;
    i = 0;
    while (i < esi_count) : (i += 1) {
        const esi: u16 = i * 3 + 7;
        try zig_enc.encode_symbol(sym_buf[0..sym_len], esi);
        const rust_off: usize = 4 + (@as(usize, i) * sym_len);
        if (!std.mem.eql(u8, sym_buf[0..sym_len], buf[rust_off .. rust_off + sym_len])) {
            return error.RaptorEncodedSymbolMismatch;
        }
        try zig_dec.received_encoded_symbol(buf[rust_off .. rust_off + sym_len], esi);
    }
    assert(zig_dec.try_decode());
    var recon: [1024]u8 = undefined;
    const recon_len = zig_dec.reconstruct_source_data(&recon) orelse return error.ZigDecodeFailed;
    assert(recon_len >= src_len);
    if (!std.mem.eql(u8, recon[0..src_len], src[0..src_len])) return error.ZigReconstructMismatch;
}

fn verify_merkle_differential(client: *OracleClient, buf: []u8) !void {
    var backing: [32 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var tree: merkle.MerkleTree = undefined;
    try tree.init(static_alloc.allocator(), 8);
    static_alloc.seal();

    var prng = stdx.Prng.from_seed(0x4d45524b);
    const depths = [_]u8{ 1, 2, 3, 5, 7 };
    var leaf_hashes: [64]merkle.Hash20 = undefined;
    var raw_req: [4096]u8 = undefined;
    var siblings: [merkle.siblings_max]merkle.Hash20 = undefined;

    for (depths) |depth| {
        const max_leaves: u16 = @as(u16, 1) << @intCast(depth - 1);
        const leaf_count: u16 = if (max_leaves == 1) 1 else (max_leaves - (max_leaves / 3));
        const leaf_len: u16 = 17;
        const proof_idx: u16 = leaf_count - 1;

        raw_req[0] = depth;
        std.mem.writeInt(u16, raw_req[1..3], leaf_count, .little);
        std.mem.writeInt(u16, raw_req[3..5], leaf_len, .little);
        var off: usize = 5;
        var i: u16 = 0;
        while (i < leaf_count) : (i += 1) {
            prng.fill(raw_req[off .. off + leaf_len]);
            leaf_hashes[i] = merkle.hash_leaf(raw_req[off .. off + leaf_len]);
            off += leaf_len;
        }
        std.mem.writeInt(u16, raw_req[off..][0..2], proof_idx, .little);
        off += 2;

        const resp = try client.call(.merkle_build, raw_req[0..off], buf);
        assert(resp.status == .ok);

        tree.build(leaf_hashes[0..leaf_count], depth);
        const zig_root = tree.root();
        if (!std.mem.eql(u8, &zig_root, buf[0..20])) return error.MerkleDifferentialRootMismatch;

        const sib_count = tree.proof(proof_idx, &siblings);
        assert(sib_count == buf[20]);
        var s: u8 = 0;
        while (s < sib_count) : (s += 1) {
            const sib_off: usize = 21 + (@as(usize, s) * 20);
            if (!std.mem.eql(u8, &siblings[s], buf[sib_off .. sib_off + 20])) {
                return error.MerkleDifferentialProofMismatch;
            }
        }
    }
}

fn verify_leanudp_differential(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x4c45414e);
    const lengths = [_]u32{ 0, 1, 16, 17, 100, 3500 };
    var payload_buf: [4096]u8 = undefined;
    var req_buf: [4102]u8 = undefined;
    var zig_wire: [8192]u8 = undefined;
    var zig_frags: [64][]const u8 = undefined;

    for (lengths) |len| {
        prng.fill(payload_buf[0..len]);
        const max_frag: u16 = 128;

        std.mem.writeInt(u16, req_buf[0..2], max_frag, .little);
        std.mem.writeInt(u32, req_buf[2..6], len, .little);
        if (len > 0) @memcpy(req_buf[6 .. 6 + len], payload_buf[0..len]);

        const resp = try client.call(.leanudp_encode, req_buf[0 .. 6 + len], buf);
        assert(resp.status == .ok);

        var zig_enc = leanudp.Encoder.init(.{
            .max_fragment_bytes = max_frag,
            .message_bytes_max = 65536,
        });
        const zig_count = try zig_enc.encode_next(payload_buf[0..len], &zig_wire, &zig_frags);
        const rust_count = std.mem.readInt(u16, buf[0..2], .little);
        if (zig_count != rust_count) return error.LeanUdpDifferentialCountMismatch;

        var off: usize = 2;
        var i: u16 = 0;
        while (i < zig_count) : (i += 1) {
            const rlen = std.mem.readInt(u16, buf[off..][0..2], .little);
            off += 2;
            if (!std.mem.eql(u8, zig_frags[i], buf[off .. off + rlen])) {
                return error.LeanUdpDifferentialBytesMismatch;
            }
            off += rlen;
        }
    }
}

fn verify_secp256k1_differential(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x53454350);
    const kp_a = crypto.KeyPair.generate(&prng);
    const kp_b = crypto.KeyPair.generate(&prng);
    const msg = "monad-raptorcast-secp-differential-message";

    const domains = [_]struct { tag: u8, domain: crypto.SigningDomain }{
        .{ .tag = 0, .domain = .raptorcast_chunk },
        .{ .tag = 1, .domain = .raptorcast_app_message },
        .{ .tag = 2, .domain = .name_record },
    };

    for (domains) |d| {
        const zig_sig = kp_a.sign(d.domain, msg);
        const zig_sig_bytes = zig_sig.to_bytes();

        var verify_req: [1 + 65 + 4 + msg.len]u8 = undefined;
        verify_req[0] = d.tag;
        @memcpy(verify_req[1..66], &zig_sig_bytes);
        std.mem.writeInt(u32, verify_req[66..70], msg.len, .little);
        @memcpy(verify_req[70..], msg);

        const v_resp = try client.call(.secp_verify, &verify_req, buf);
        assert(v_resp.status == .ok);
        assert(v_resp.payload_len == 118);
        const zig_comp = kp_a.public_key.to_compressed();
        const zig_uncomp = kp_a.public_key.to_uncompressed();
        const zig_node_hash = kp_a.public_key.node_id_hash();
        if (!std.mem.eql(u8, &zig_comp, buf[0..33])) return error.SecpVerifyCompressedMismatch;
        if (!std.mem.eql(u8, &zig_uncomp, buf[33..98])) return error.SecpVerifyUncompMismatch;
        if (!std.mem.eql(u8, &zig_node_hash, buf[98..118])) return error.SecpNodeIdHashMismatch;

        var sign_req: [32 + 1 + 4 + msg.len + 33]u8 = undefined;
        @memcpy(sign_req[0..32], &kp_b.secret_key.bytes);
        sign_req[32] = d.tag;
        std.mem.writeInt(u32, sign_req[33..37], msg.len, .little);
        @memcpy(sign_req[37 .. 37 + msg.len], msg);
        @memcpy(sign_req[37 + msg.len ..], &zig_comp);

        const s_resp = try client.call(.secp_sign, &sign_req, buf);
        assert(s_resp.status == .ok);
        assert(s_resp.payload_len == 130);

        const rust_sig = try crypto.Signature.from_bytes(buf[0..65]);
        const recovered = try rust_sig.recover(d.domain, msg);
        if (!recovered.eql(&kp_b.public_key)) return error.SecpRustSigRecoverMismatch;

        const zig_ecdh = kp_b.ecdh(&kp_a.public_key);
        if (!std.mem.eql(u8, &zig_ecdh, buf[65..97])) return error.SecpEcdhMismatch;
    }
}

fn verify_wireauth_live_interop(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x57495245);
    const initiator_kp = crypto.KeyPair.generate(&prng);
    const responder_kp = crypto.KeyPair.generate(&prng);
    const psk = [_]u8{0x5a} ** 32;

    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 1_000_000 });
    var mgr_prng = stdx.Prng.from_seed(0x12345678);
    var cfg = wireauth.Config.default_small();
    cfg.psk = psk;

    var initiator: wireauth.Manager = undefined;
    try initiator.init(static_alloc.allocator(), .{
        .config = cfg,
        .local_static_key = initiator_kp,
        .clock = &clock,
        .prng = &mgr_prng,
    });
    static_alloc.seal();

    const remote_addr = wireauth.SocketAddr{
        .ip = .{ .v4 = .{ 127, 0, 0, 1 } },
        .port = 9001,
    };
    _ = try initiator.connect(&responder_kp.public_key, remote_addr, 0);
    const init_pkt = initiator.next_outbound_packet() orelse return error.MissingInitPacket;
    assert(init_pkt.len == 150);

    var init_req: [32 + 32 + 150]u8 = undefined;
    @memcpy(init_req[0..32], &responder_kp.secret_key.bytes);
    @memcpy(init_req[32..64], &psk);
    @memcpy(init_req[64..214], init_pkt.bytes[0..init_pkt.len]);

    const r1 = try client.call(.wireauth_resp_init, &init_req, buf);
    assert(r1.status == .ok);
    assert(r1.payload_len == 93);
    const disp1 = try initiator.dispatch_packet(buf[0..93], remote_addr);
    assert(disp1 == .handshake_completed);

    try verify_wireauth_data_exchange(
        client,
        &initiator,
        &initiator_kp.public_key,
        &responder_kp.public_key,
        remote_addr,
        buf,
    );
}

fn verify_wireauth_data_exchange(
    client: *OracleClient,
    initiator: *wireauth.Manager,
    initiator_pub: *const crypto.PublicKey,
    responder_pub: *const crypto.PublicKey,
    remote_addr: wireauth.SocketAddr,
    buf: []u8,
) !void {
    const msg_to_rust = "hello-from-zig-wireauth";
    const msg_from_rust = "hello-from-rust-monad-wireauth";
    var wire_tx: [32 + msg_to_rust.len]u8 = undefined;
    @memcpy(wire_tx[32..], msg_to_rust);
    try initiator.encrypt_packet_by_public_key(responder_pub, &wire_tx);

    var data_req: [2 + wire_tx.len + 2 + msg_from_rust.len]u8 = undefined;
    std.mem.writeInt(u16, data_req[0..2], wire_tx.len, .little);
    @memcpy(data_req[2 .. 2 + wire_tx.len], &wire_tx);
    const reply_off = 2 + wire_tx.len;
    std.mem.writeInt(u16, data_req[reply_off..][0..2], msg_from_rust.len, .little);
    @memcpy(data_req[reply_off + 2 ..], msg_from_rust);

    const r2 = try client.call(.wireauth_resp_data, &data_req, buf);
    assert(r2.status == .ok);
    const init_pub_comp = initiator_pub.to_compressed();
    if (!std.mem.eql(u8, buf[0..33], &init_pub_comp)) return error.WireAuthPeerKeyMismatch;

    const dec_len = std.mem.readInt(u16, buf[33..35], .little);
    if (!std.mem.eql(u8, buf[35 .. 35 + dec_len], msg_to_rust)) {
        return error.WireAuthRustDecryptMismatch;
    }

    const reply_wire_off: usize = 35 + dec_len;
    const reply_wire_len = std.mem.readInt(u16, buf[reply_wire_off..][0..2], .little);
    const disp2 = try initiator.dispatch_packet(
        buf[reply_wire_off + 2 .. reply_wire_off + 2 + reply_wire_len],
        remote_addr,
    );
    switch (disp2) {
        .data => |d| {
            if (!std.mem.eql(u8, d.plaintext, msg_from_rust)) {
                return error.WireAuthZigDecryptMismatch;
            }
        },
        else => return error.WireAuthExpectedData,
    }
    assert(reply_wire_len == 32 + msg_from_rust.len);
}

fn verify_chacha_shuffle_differential(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x43484143);
    const counts = [_]u16{ 1, 2, 3, 7, 16, 64, 150, 300 };
    var zig_out: [300]u16 = undefined;
    var req: [34]u8 = undefined;

    for (counts) |count| {
        var seed: [32]u8 = undefined;
        prng.fill(&seed);
        @memcpy(req[0..32], &seed);
        std.mem.writeInt(u16, req[32..34], count, .little);

        const resp = try client.call(.chacha_shuffle, &req, buf);
        assert(resp.status == .ok);
        assert(resp.payload_len == @as(u32, count) * 2);

        raptorcast.shuffle_indices(&seed, zig_out[0..count]);
        var i: u16 = 0;
        while (i < count) : (i += 1) {
            const rust_val = std.mem.readInt(u16, buf[@as(usize, i) * 2 ..][0..2], .little);
            if (zig_out[i] != rust_val) return error.ChaChaShuffleMismatch;
        }
    }
}

fn verify_raptor_zig_to_rust_decode(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x5a325230);
    var src: [300]u8 = undefined;
    prng.fill(&src);

    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var zig_enc: raptor.Encoder = undefined;
    try zig_enc.init(static_alloc.allocator(), .{ .source_data = &src, .symbol_len = 32 });
    static_alloc.seal();

    const k: u16 = @intCast(zig_enc.num_source_symbols());
    const sym_count: u16 = 20;
    assert(k == 10);

    var req: [8 + sym_count * (2 + 32)]u8 = undefined;
    std.mem.writeInt(u16, req[0..2], k, .little);
    std.mem.writeInt(u16, req[2..4], 32, .little);
    std.mem.writeInt(u16, req[4..6], sym_count + 4, .little);
    std.mem.writeInt(u16, req[6..8], sym_count, .little);

    var i: u16 = 0;
    while (i < sym_count) : (i += 1) {
        const esi: u16 = i * 7 + 11;
        const off: usize = 8 + (@as(usize, i) * 34);
        std.mem.writeInt(u16, req[off..][0..2], esi, .little);
        try zig_enc.encode_symbol(req[off + 2 .. off + 34], esi);
    }

    const resp = try client.call(.raptor_decode, &req, buf);
    assert(resp.status == .ok);
    assert(buf[0] == 1);
    if (!std.mem.eql(u8, buf[1 .. 1 + src.len], &src)) return error.ZigToRustRaptorMismatch;
}

fn verify_leanudp_zig_to_rust_decode(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x4c454445);
    var payload: [1200]u8 = undefined;
    prng.fill(&payload);

    var enc = leanudp.Encoder.init(.{ .max_fragment_bytes = 200, .message_bytes_max = 4096 });
    var wire: [2048]u8 = undefined;
    var frags: [16][]const u8 = undefined;
    const count = try enc.encode_next(&payload, &wire, &frags);
    assert(count >= 6);

    var req: [4096]u8 = undefined;
    std.mem.writeInt(u16, req[0..2], count, .little);
    var off: usize = 2;
    var i: u16 = count;
    while (i > 0) {
        i -= 1;
        std.mem.writeInt(u16, req[off..][0..2], @intCast(frags[i].len), .little);
        off += 2;
        @memcpy(req[off .. off + frags[i].len], frags[i]);
        off += frags[i].len;
    }

    const resp = try client.call(.leanudp_decode, req[0..off], buf);
    assert(resp.status == .ok);
    assert(buf[0] == 1);
    if (!std.mem.eql(u8, buf[1 .. 1 + payload.len], &payload)) {
        return error.ZigToRustLeanUdpMismatch;
    }
}

fn verify_raptorcast_v0_v1_packets_differential(client: *OracleClient, buf: []u8) !void {
    var prng = stdx.Prng.from_seed(0x52435631);
    const proposer = crypto.KeyPair.generate(&prng);
    const val_a = crypto.KeyPair.generate(&prng);
    const val_b = crypto.KeyPair.generate(&prng);
    const validators = [_]raptorcast.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 200 },
        .{ .node = val_b.public_key, .stake = 300 },
    };

    var backing: [2 * 1024 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var scratch: raptorcast.BuildScratch = undefined;
    try scratch.init(static_alloc.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = raptorcast.packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    static_alloc.seal();

    var app_msg: [3200]u8 = undefined;
    prng.fill(&app_msg);
    const builder = raptorcast.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 2_000_000_000_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = raptorcast.packet.v0_default_depth,
        .v0_redundancy = raptorcast.Redundancy.from_u8(2),
    };

    const n_v0 = try builder.build_v0_unicast(
        .{ .primary = 1 },
        &val_a.public_key,
        &app_msg,
        &scratch,
    );
    try check_packets_with_oracle(
        client,
        .verify_v0_packets,
        scratch.packets[0..n_v0],
        &proposer.public_key,
        &app_msg,
        buf,
    );

    const n_v1 = try builder.build_v1_primary(1, 42, &validators, &app_msg, &scratch);
    try check_packets_with_oracle(
        client,
        .verify_v1_packets,
        scratch.packets[0..n_v1],
        &proposer.public_key,
        &app_msg,
        buf,
    );
}

fn check_packets_with_oracle(
    client: *OracleClient,
    opcode: OracleClient.Opcode,
    packets: []const raptorcast.packet.BuiltPacket,
    expected_author: *const crypto.PublicKey,
    expected_msg: []const u8,
    buf: []u8,
) !void {
    assert(packets.len > 0);
    assert(packets.len <= 32);
    var req: [60 * 1024]u8 = undefined;
    std.mem.writeInt(u16, req[0..2], @intCast(packets.len), .little);
    var off: usize = 2;
    for (packets) |pkt| {
        std.mem.writeInt(u16, req[off..][0..2], @intCast(pkt.data.len), .little);
        off += 2;
        @memcpy(req[off .. off + pkt.data.len], pkt.data);
        off += pkt.data.len;
    }

    const resp = try client.call(opcode, req[0..off], buf);
    assert(resp.status == .ok);
    const author_comp = expected_author.to_compressed();
    if (!std.mem.eql(u8, buf[0..33], &author_comp)) return error.PacketOracleAuthorMismatch;
    if (!std.mem.eql(u8, buf[33 .. 33 + expected_msg.len], expected_msg)) {
        return error.PacketOraclePayloadMismatch;
    }
}
