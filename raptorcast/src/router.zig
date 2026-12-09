const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const rlp = @import("rlp");
const wireauth = @import("wireauth");
const leanudp = @import("leanudp");
const dataplane = @import("dataplane");
const peer_discovery = @import("peer_discovery");
const raptorcast = @import("raptorcast");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const udp_packet_bytes_max: u16 = 1500;
pub const validators_max: u16 = 64;
pub const peer_table_cap: u16 = 128;
pub const discovered_peers_max: u16 = 64;
const rlp_envelope_overhead_bytes: u32 = 128;
const tcp_frame_overhead_bytes: u32 = 256;
const wireauth_data_hdr_bytes: u16 = wireauth.messages.data_packet_header_bytes;
pub const v0_segment_len_max: u16 = @min(
    raptorcast.packet.v0_max_segment_len,
    udp_packet_bytes_max - wireauth_data_hdr_bytes,
);
const tcp_sig_verifications_per_sec: u32 = 500;

comptime {
    comptime_assert(udp_packet_bytes_max == 1500);
    comptime_assert(validators_max == 64);
    comptime_assert(peer_table_cap > validators_max);
    comptime_assert(wireauth_data_hdr_bytes == 32);
    comptime_assert(v0_segment_len_max == 1468);
    comptime_assert(v0_segment_len_max + wireauth_data_hdr_bytes <= udp_packet_bytes_max);
    comptime_assert(udp_packet_bytes_max > wireauth_data_hdr_bytes + leanudp.header_bytes);
    comptime_assert(tcp_frame_overhead_bytes > raptorcast.message.tcp_signature_bytes);
    comptime_assert(tcp_sig_verifications_per_sec > 0);
}

pub const TransportKind = enum(u8) {
    auth_udp,
    direct_udp,
    tcp,
};

pub const RouterConfig = struct {
    self_kp: crypto.KeyPair,
    self_record: peer_discovery.NameRecord,
    wireauth_config: wireauth.Config,
    allow_private_ips: bool,
    v0_segment_len: u16,
    max_age_ms: u64,
    action_queue_cap: u16,
    payload_bytes_max: u32,
};

pub const RouterAction = union(enum) {
    auth_udp_send: struct {
        to: dataplane.Ipv4Endpoint,
        len: u16,
        data: [udp_packet_bytes_max]u8,
    },
    direct_udp_send: struct {
        to: dataplane.Ipv4Endpoint,
        len: u16,
        data: [udp_packet_bytes_max]u8,
    },
    tcp_send: struct {
        to: dataplane.Ipv4Endpoint,
        len: u32,
        payload_offset: u32,
    },
    app_message: struct {
        transport: TransportKind,
        sender: crypto.PublicKey,
        len: u32,
        payload_offset: u32,
    },
};

pub const PoppedAction = union(enum) {
    auth_udp_send: struct {
        to: dataplane.Ipv4Endpoint,
        data: []const u8,
    },
    direct_udp_send: struct {
        to: dataplane.Ipv4Endpoint,
        data: []const u8,
    },
    tcp_send: struct {
        to: dataplane.Ipv4Endpoint,
        data: []const u8,
    },
    app_message: struct {
        transport: TransportKind,
        sender: crypto.PublicKey,
        payload: []const u8,
    },
};

pub const DiscoveredPeer = struct {
    pub_key: crypto.PublicKey,
    record: peer_discovery.MonadNameRecord,
};

const PeerEntry = struct {
    occupied: bool,
    pub_key: crypto.PublicKey,
    auth_ep: ?dataplane.Ipv4Endpoint,
    direct_ep: ?dataplane.Ipv4Endpoint,
    last_seen_seq: u64,
};

pub const Error = error{
    InvalidConfig,
    InvalidEndpoint,
    DisallowedEndpoint,
    TooManyValidators,
    PayloadTooLarge,
    ActionQueueFull,
    PayloadQueueFull,
    RateLimited,
    InvalidTcpFrame,
    DisallowedTcpMessageType,
    BlockedEndpoint,
};

/// Pure deterministic MultiRouter coordinator over Auth UDP, DirectUDP, and signed TCP.
/// Zero OS syscalls and zero allocations after `init`.
pub const Router = struct {
    self_kp: crypto.KeyPair,
    self_signed_record: peer_discovery.MonadNameRecord,
    clock: *stdx.Clock,
    prng: *stdx.Prng,
    auth_wa_prng: stdx.Prng,
    direct_wa_prng: stdx.Prng,
    allow_private_ips: bool,
    v0_segment_len: u16,
    payload_bytes_max: u32,

    auth_wa: wireauth.Manager,
    direct_wa: wireauth.Manager,
    lean_enc: leanudp.Encoder,
    lean_dec: leanudp.Decoder,
    udp_state: raptorcast.UdpState,
    scratch: raptorcast.BuildScratch,
    discovery: peer_discovery.PeerDiscovery,
    addrlist: dataplane.Addrlist,

    validators: [validators_max]raptorcast.ValidatorStake,
    validators_len: u16,
    current_epoch: u64,

    peer_table: [peer_table_cap]PeerEntry,
    peer_table_len: u16,
    peer_touch_seq: u64,
    discovered_peers: [discovered_peers_max]DiscoveredPeer,
    discovered_peers_len: u16,

    tcp_sig_rate_limiter: peer_discovery.TokenBucket,

    pings_received: u64,
    pongs_received: u64,
    last_pong_id: u32,
    lookup_requests_received: u64,
    lookup_responses_received: u64,
    invalid_tcp_frames_dropped: u64,

    actions: []RouterAction,
    actions_head: u16,
    actions_len: u16,
    actions_cap: u16,

    payload_ring: []u8,
    payload_head: u32,
    payload_used: u32,
    payload_cap: u32,

    lean_wire_buf: []u8,
    lean_frags_buf: [][]const u8,
    lean_decode_buf: []u8,
    router_msg_buf: []u8,
    tcp_frame_buf: []u8,
    disc_rlp_buf: [peer_discovery.message_rlp_bytes_max]u8,
    disc_msg_scratch: peer_discovery.PeerDiscoveryMessage,

    pub fn init(
        target: *Router,
        gpa: std.mem.Allocator,
        clock: *stdx.Clock,
        prng: *stdx.Prng,
        config: RouterConfig,
    ) !void {
        assert(@intFromPtr(target) != 0);
        try validate_router_config(&config);

        const signed_rec = try peer_discovery.MonadNameRecord.sign(
            &config.self_record,
            &config.self_kp,
        );
        target.self_kp = config.self_kp;
        target.self_signed_record = signed_rec;
        target.clock = clock;
        target.prng = prng;
        target.allow_private_ips = config.allow_private_ips;
        target.v0_segment_len = config.v0_segment_len;
        target.payload_bytes_max = config.payload_bytes_max;

        try init_subsystems(target, gpa, clock, prng, &config);
        try init_buffers(target, gpa, &config);
        init_tables_and_counters(target);

        assert(target.actions_len == 0);
        assert(target.payload_used == 0);
    }

    pub fn set_validators(
        self: *Router,
        epoch: u64,
        validators: []const raptorcast.ValidatorStake,
    ) !void {
        assert(self.validators_len <= validators_max);
        if (validators.len > validators_max) return error.TooManyValidators;

        const count: u16 = @intCast(validators.len);
        var pks: [validators_max]crypto.PublicKey = undefined;
        var idx: u16 = 0;
        while (idx < count) : (idx += 1) {
            self.validators[idx] = validators[idx];
            pks[idx] = validators[idx].node;
        }
        self.validators_len = count;
        self.current_epoch = epoch;

        self.auth_wa.set_priority_peers(pks[0..count]);
        self.direct_wa.set_priority_peers(pks[0..count]);
        self.discovery.update_current_round(self.discovery.current_round, epoch);
        self.discovery.update_validator_set(epoch, pks[0..count]);
        try self.drain_discovery_actions(null, null);
        assert(self.validators_len == count);
    }

    pub fn has_auth_session(self: *const Router, peer_pub: *const crypto.PublicKey) bool {
        assert(self.actions_len <= self.actions_cap);
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        return self.auth_wa.has_transport_by_public_key(peer_pub);
    }

    pub fn has_direct_session(self: *const Router, peer_pub: *const crypto.PublicKey) bool {
        assert(self.actions_len <= self.actions_cap);
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        return self.direct_wa.has_transport_by_public_key(peer_pub);
    }

    pub fn discovered_peers_slice(self: *const Router) []const DiscoveredPeer {
        assert(self.discovered_peers_len <= discovered_peers_max);
        const out = self.discovered_peers[0..self.discovered_peers_len];
        assert(out.len == self.discovered_peers_len);
        return out;
    }

    pub fn dial_auth_peer(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        self.upsert_peer(peer_pub, peer_ep, null);
        _ = try self.auth_wa.connect(peer_pub, endpoint_to_wa(peer_ep), 1);
        try self.flush_auth_outbound();
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn dial_direct_peer(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        self.upsert_peer(peer_pub, null, peer_ep);
        _ = try self.direct_wa.connect(peer_pub, endpoint_to_wa(peer_ep), 1);
        try self.flush_direct_outbound();
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn send_ping(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        ping_id: u32,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        self.upsert_peer(peer_pub, peer_ep, null);
        const msg = peer_discovery.PeerDiscoveryMessage{
            .ping = .{
                .id = ping_id,
                .local_name_record = self.self_signed_record,
            },
        };
        try self.send_peer_discovery_v0(peer_pub, peer_ep, &msg);
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn send_peer_lookup(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        lookup_id: u32,
        target: *const crypto.PublicKey,
        open_discovery: bool,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        self.upsert_peer(peer_pub, peer_ep, null);
        self.register_outstanding_lookup(lookup_id, peer_pub, open_discovery);

        const msg = peer_discovery.PeerDiscoveryMessage{
            .peer_lookup_request = .{
                .lookup_id = lookup_id,
                .target = target.*,
                .open_discovery = open_discovery,
            },
        };
        try self.send_peer_discovery_v0(peer_pub, peer_ep, &msg);
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn send_v0_app(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        app_payload: []const u8,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        if (app_payload.len > self.payload_bytes_max) return error.PayloadTooLarge;

        self.upsert_peer(peer_pub, peer_ep, null);
        const router_msg = try raptorcast.message.encode_router_bytes_payload(
            .app,
            app_payload,
            self.router_msg_buf,
        );
        try self.send_v0_unicast_bytes(peer_pub, peer_ep, router_msg);
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn send_direct_app(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        app_payload: []const u8,
    ) !void {
        assert(peer_pub.compressed[0] == 0x02 or peer_pub.compressed[0] == 0x03);
        try self.validate_endpoint(peer_ep);
        if (app_payload.len > self.payload_bytes_max) return error.PayloadTooLarge;

        self.upsert_peer(peer_pub, null, peer_ep);
        const router_msg = try raptorcast.message.encode_router_bytes_payload(
            .app,
            app_payload,
            self.router_msg_buf,
        );
        const frag_count = try self.lean_enc.encode_next(
            router_msg,
            self.lean_wire_buf,
            self.lean_frags_buf,
        );
        assert(frag_count > 0);

        var idx: u16 = 0;
        while (idx < frag_count) : (idx += 1) {
            const frag = self.lean_frags_buf[idx];
            const total: u16 = wireauth_data_hdr_bytes + @as(u16, @intCast(frag.len));
            assert(total <= udp_packet_bytes_max);
            var wire_buf: [udp_packet_bytes_max]u8 = undefined;
            @memcpy(wire_buf[wireauth_data_hdr_bytes..total], frag);
            try self.direct_wa.encrypt_packet_by_public_key(peer_pub, wire_buf[0..total]);
            try self.push_udp_action(.direct_udp, peer_ep, wire_buf[0..total]);
        }
        assert(idx == frag_count);
    }

    pub fn send_tcp_app(
        self: *Router,
        peer_ep: dataplane.Ipv4Endpoint,
        app_payload: []const u8,
    ) !void {
        assert(self.actions_len <= self.actions_cap);
        try self.validate_endpoint(peer_ep);
        if (app_payload.len > self.payload_bytes_max) return error.PayloadTooLarge;

        const router_msg = try raptorcast.message.encode_router_bytes_payload(
            .app,
            app_payload,
            self.router_msg_buf,
        );
        const frame = try raptorcast.message.encode_tcp_frame(
            &self.self_kp,
            router_msg,
            self.tcp_frame_buf,
        );
        try self.push_tcp_send_action(peer_ep, frame);
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn on_auth_udp_recv(
        self: *Router,
        from: dataplane.Ipv4Endpoint,
        packet: []u8,
    ) !void {
        assert(self.actions_len <= self.actions_cap);
        if (self.is_blocked_endpoint(from)) return;

        const disp = self.auth_wa.dispatch_packet(packet, endpoint_to_wa(from)) catch {
            try self.flush_auth_outbound();
            return;
        };
        try self.flush_auth_outbound();

        switch (disp) {
            .handshake_accepted => |h| self.upsert_peer(&h.remote_public_key, from, null),
            .handshake_completed => |h| self.upsert_peer(&h.remote_public_key, from, null),
            .keepalive => |pk| self.upsert_peer(&pk, from, null),
            .cookie_accepted => |ok| {
                if (ok) try self.retry_auth_after_cookie(from);
            },
            .data => |d| {
                self.upsert_peer(&d.remote_public_key, from, null);
                try self.handle_auth_raptorcast(from, &d.remote_public_key, d.plaintext);
            },
            .cookie_challenged, .dropped_under_load => {},
        }
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn on_direct_udp_recv(
        self: *Router,
        from: dataplane.Ipv4Endpoint,
        packet: []u8,
    ) !void {
        assert(self.actions_len <= self.actions_cap);
        if (self.is_blocked_endpoint(from)) return;

        const disp = self.direct_wa.dispatch_packet(packet, endpoint_to_wa(from)) catch {
            try self.flush_direct_outbound();
            return;
        };
        try self.flush_direct_outbound();

        switch (disp) {
            .handshake_accepted => |h| self.upsert_peer(&h.remote_public_key, null, from),
            .handshake_completed => |h| self.upsert_peer(&h.remote_public_key, null, from),
            .keepalive => |pk| self.upsert_peer(&pk, null, from),
            .cookie_accepted => |ok| {
                if (ok) try self.retry_direct_after_cookie(from);
            },
            .data => |d| {
                self.upsert_peer(&d.remote_public_key, null, from);
                try self.handle_direct_leanudp(&d.remote_public_key, d.plaintext);
            },
            .cookie_challenged, .dropped_under_load => {},
        }
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn on_tcp_frame(
        self: *Router,
        peer: dataplane.Ipv4Endpoint,
        frame: []const u8,
    ) Error!void {
        assert(self.actions_len <= self.actions_cap);
        if (self.is_blocked_endpoint(peer)) return error.BlockedEndpoint;

        if (!self.is_trusted_tcp_ip(peer.ip)) {
            if (!self.tcp_sig_rate_limiter.try_acquire(self.clock.monotonic_ns)) {
                return error.RateLimited;
            }
        }

        const decoded = raptorcast.message.decode_tcp_frame(
            frame,
            .{ .allow_zstd = false },
        ) catch {
            self.reject_tcp_peer(peer.ip);
            return error.InvalidTcpFrame;
        };
        if (decoded.router.message_type != .app) {
            self.reject_tcp_peer(peer.ip);
            return error.DisallowedTcpMessageType;
        }
        const rlp_limit: u32 = self.payload_bytes_max + rlp_envelope_overhead_bytes;
        if (decoded.router.payload_rlp.len > rlp_limit) {
            self.reject_tcp_peer(peer.ip);
            return error.PayloadTooLarge;
        }

        const payload = unwrap_app_payload(decoded.router.payload_rlp) catch {
            self.reject_tcp_peer(peer.ip);
            return error.InvalidTcpFrame;
        };
        if (payload.len > self.payload_bytes_max) {
            self.reject_tcp_peer(peer.ip);
            return error.PayloadTooLarge;
        }
        assert(payload.len <= self.payload_bytes_max);
        try self.push_app_message_action(.tcp, &decoded.sender, payload);
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn tick(self: *Router) !void {
        assert(self.actions_len <= self.actions_cap);
        self.auth_wa.tick();
        self.direct_wa.tick();
        _ = self.addrlist.expire_bans(self.clock.monotonic_ns);
        try self.flush_auth_outbound();
        try self.flush_direct_outbound();
        assert(self.actions_len <= self.actions_cap);
    }

    pub fn pop_action(self: *Router, out_buf: []u8) ?PoppedAction {
        assert(self.actions_len <= self.actions_cap);
        if (self.actions_len == 0) return null;

        const action = self.actions[self.actions_head];
        self.actions_head = @intCast((@as(u32, self.actions_head) + 1) % self.actions_cap);
        self.actions_len -= 1;

        return switch (action) {
            .auth_udp_send => |a| blk: {
                assert(a.len <= out_buf.len);
                @memcpy(out_buf[0..a.len], a.data[0..a.len]);
                break :blk .{ .auth_udp_send = .{ .to = a.to, .data = out_buf[0..a.len] } };
            },
            .direct_udp_send => |a| blk: {
                assert(a.len <= out_buf.len);
                @memcpy(out_buf[0..a.len], a.data[0..a.len]);
                break :blk .{ .direct_udp_send = .{ .to = a.to, .data = out_buf[0..a.len] } };
            },
            .tcp_send => |a| blk: {
                const slice = self.pop_payload_bytes(a.payload_offset, a.len, out_buf);
                break :blk .{ .tcp_send = .{ .to = a.to, .data = slice } };
            },
            .app_message => |a| blk: {
                const slice = self.pop_payload_bytes(a.payload_offset, a.len, out_buf);
                break :blk .{ .app_message = .{
                    .transport = a.transport,
                    .sender = a.sender,
                    .payload = slice,
                } };
            },
        };
    }

    fn handle_auth_raptorcast(
        self: *Router,
        from: dataplane.Ipv4Endpoint,
        sender: *const crypto.PublicKey,
        plaintext: []const u8,
    ) !void {
        assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
        var epoch_vals: [1]raptorcast.EpochValidators = .{.{
            .epoch = self.current_epoch,
            .validators = self.validators[0..self.validators_len],
        }};
        const vals_slice: []const raptorcast.EpochValidators = if (self.validators_len > 0)
            epoch_vals[0..1]
        else
            &.{};
        const env = raptorcast.HandleEnv{
            .now_unix_ts_ms = self.clock.unix_ts_ms,
            .sender = sender.*,
            .epoch_validators = vals_slice,
            .secondary_groups = &.{},
            .proposer_checker = raptorcast.ProposerChecker.allow_all(),
        };
        const outcome = self.udp_state.handle_packet(plaintext, &env);
        if (outcome.rebroadcast) |rb| {
            try self.forward_rebroadcast(rb.targets, plaintext);
        }
        const dec = outcome.decoded orelse return;

        const router_msg = raptorcast.message.decode_router_message(
            dec.app_message,
            .{ .allow_zstd = false },
        ) catch return;

        switch (router_msg.message_type) {
            .app => {
                const rlp_limit: u32 = self.payload_bytes_max + rlp_envelope_overhead_bytes;
                if (router_msg.payload_rlp.len > rlp_limit) return;
                const payload = unwrap_app_payload(router_msg.payload_rlp) catch return;
                if (payload.len > self.payload_bytes_max) return;
                try self.push_app_message_action(.auth_udp, &dec.author, payload);
            },
            .peer_discovery => {
                peer_discovery.PeerDiscoveryMessage.decode_into(
                    router_msg.payload_rlp,
                    &self.disc_msg_scratch,
                ) catch return;
                try self.handle_peer_discovery(from, &dec.author);
            },
            .full_nodes_group => {},
        }
        assert(self.actions_len <= self.actions_cap);
    }

    fn forward_rebroadcast(
        self: *Router,
        targets: []const crypto.PublicKey,
        plaintext: []const u8,
    ) Error!void {
        assert(self.actions_len <= self.actions_cap);
        if (plaintext.len == 0) return;
        if (plaintext.len > udp_packet_bytes_max - wireauth_data_hdr_bytes) return;

        const total: u16 = wireauth_data_hdr_bytes + @as(u16, @intCast(plaintext.len));
        const target_count: u16 = @intCast(targets.len);
        var idx: u16 = 0;
        while (idx < target_count) : (idx += 1) {
            const target = &targets[idx];
            if (target.eql(&self.self_kp.public_key)) continue;
            const ep = self.lookup_auth_endpoint(target) orelse continue;
            if (!self.auth_wa.has_transport_by_public_key(target)) continue;

            var wire_buf: [udp_packet_bytes_max]u8 = undefined;
            @memcpy(wire_buf[wireauth_data_hdr_bytes..total], plaintext);
            self.auth_wa.encrypt_packet_by_public_key(target, wire_buf[0..total]) catch continue;
            try self.push_udp_action(.auth_udp, ep, wire_buf[0..total]);
        }
        assert(idx == target_count);
    }

    fn handle_peer_discovery(
        self: *Router,
        from: dataplane.Ipv4Endpoint,
        sender: *const crypto.PublicKey,
    ) !void {
        assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
        const src = peer_discovery.PeerSource{
            .id = sender.*,
            .addr = peer_discovery.SocketAddrV4.init(from.ip, from.port),
        };
        switch (self.disc_msg_scratch) {
            .ping => |*ping_msg| {
                self.pings_received += 1;
                self.discovery.handle_ping(&src, ping_msg);
            },
            .pong => |pong_msg| {
                self.pongs_received += 1;
                self.last_pong_id = pong_msg.ping_id;
                self.discovery.handle_pong(&src, pong_msg);
            },
            .peer_lookup_request => |*req| {
                self.lookup_requests_received += 1;
                self.discovery.handle_peer_lookup_request(&src, req);
            },
            .peer_lookup_response => |*resp| {
                self.lookup_responses_received += 1;
                const drops_before = self.discovery.metrics.drop_lookup_response;
                self.discovery.handle_peer_lookup_response(&src, resp);
                if (self.discovery.metrics.drop_lookup_response == drops_before) {
                    self.record_discovered_peers(resp);
                }
            },
            .full_node_raptorcast_request => {
                self.discovery.handle_full_node_raptorcast_request(sender);
            },
            .full_node_raptorcast_response => {
                self.discovery.handle_full_node_raptorcast_response(sender);
            },
        }
        try self.drain_discovery_actions(sender, from);
        assert(self.discovery.pending_actions().len == 0);
    }

    fn drain_discovery_actions(
        self: *Router,
        sender: ?*const crypto.PublicKey,
        sender_ep: ?dataplane.Ipv4Endpoint,
    ) !void {
        assert(self.actions_len <= self.actions_cap);
        defer self.discovery.clear_actions();
        const actions = self.discovery.pending_actions();
        var idx: u32 = 0;
        while (idx < actions.len) : (idx += 1) {
            switch (actions[idx]) {
                .ping_pong_command => |*cmd| {
                    const ep = self.resolve_discovery_endpoint_opt(
                        &cmd.target,
                        sender,
                        sender_ep,
                        cmd.name_record.authenticated_udp_socket(),
                    ) orelse continue;
                    if (ep.port == 0) continue;
                    if (self.auth_wa.has_transport_by_public_key(&cmd.target)) {
                        try self.send_peer_discovery_v0(&cmd.target, ep, &cmd.message);
                    }
                },
                .router_command => |*cmd| {
                    const fallback: ?peer_discovery.SocketAddrV4 = null;
                    const ep = self.resolve_discovery_endpoint_opt(
                        &cmd.target,
                        sender,
                        sender_ep,
                        fallback,
                    ) orelse continue;
                    if (ep.port == 0) continue;
                    if (self.auth_wa.has_transport_by_public_key(&cmd.target)) {
                        try self.send_peer_discovery_v0(&cmd.target, ep, &cmd.message);
                    }
                },
                .schedule_timer, .cancel_timer, .persist_peers => {},
            }
        }
        assert(idx == actions.len);
    }

    fn handle_direct_leanudp(
        self: *Router,
        sender: *const crypto.PublicKey,
        plaintext: []const u8,
    ) !void {
        assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
        const identity = std.mem.readInt(u64, sender.compressed[1..9], .little);
        const tier: leanudp.Tier = if (self.direct_wa.is_priority_peer(sender))
            .priority
        else
            .regular;

        const res = self.lean_dec.decode(.{
            .identity = identity,
            .tier = tier,
            .now_monotonic_ns = self.clock.monotonic_ns,
            .packet = plaintext,
            .out_message = self.lean_decode_buf,
        }) catch return;

        switch (res) {
            .incomplete => {},
            .complete => |msg_len| {
                const router_msg = raptorcast.message.decode_router_message(
                    self.lean_decode_buf[0..msg_len],
                    .{ .allow_zstd = false },
                ) catch return;
                if (router_msg.message_type != .app) return;
                const rlp_limit: u32 = self.payload_bytes_max + rlp_envelope_overhead_bytes;
                if (router_msg.payload_rlp.len > rlp_limit) return;
                const payload = unwrap_app_payload(router_msg.payload_rlp) catch return;
                if (payload.len > self.payload_bytes_max) return;
                try self.push_app_message_action(.direct_udp, sender, payload);
            },
        }
        assert(self.actions_len <= self.actions_cap);
    }

    fn send_peer_discovery_v0(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        msg: *const peer_discovery.PeerDiscoveryMessage,
    ) !void {
        assert(peer_ep.port > 0);
        const disc_rlp = try msg.encode(&self.disc_rlp_buf);
        const router_msg = try raptorcast.message.encode_router_message(
            .peer_discovery,
            disc_rlp,
            self.router_msg_buf,
        );
        try self.send_v0_unicast_bytes(peer_pub, peer_ep, router_msg);
        assert(self.actions_len <= self.actions_cap);
    }

    fn send_v0_unicast_bytes(
        self: *Router,
        peer_pub: *const crypto.PublicKey,
        peer_ep: dataplane.Ipv4Endpoint,
        router_msg: []const u8,
    ) !void {
        assert(peer_ep.port > 0);
        assert(router_msg.len > 0);
        const builder = raptorcast.MessageBuilder{
            .keypair = &self.self_kp,
            .unix_ts_ms = self.clock.unix_ts_ms,
            .v0_segment_len = self.v0_segment_len,
            .v0_merkle_depth = raptorcast.packet.v0_default_depth,
            .v0_redundancy = raptorcast.Redundancy.from_u8(2),
        };
        const pkt_count = try builder.build_v0_unicast(
            .{ .primary = self.current_epoch },
            peer_pub,
            router_msg,
            &self.scratch,
        );
        assert(pkt_count > 0);

        var idx: u16 = 0;
        while (idx < pkt_count) : (idx += 1) {
            const pkt = self.scratch.packets[idx];
            const total: u16 = wireauth_data_hdr_bytes + @as(u16, @intCast(pkt.data.len));
            assert(total <= udp_packet_bytes_max);
            var wire_buf: [udp_packet_bytes_max]u8 = undefined;
            @memcpy(wire_buf[wireauth_data_hdr_bytes..total], pkt.data);
            try self.auth_wa.encrypt_packet_by_public_key(peer_pub, wire_buf[0..total]);
            try self.push_udp_action(.auth_udp, peer_ep, wire_buf[0..total]);
        }
        assert(idx == pkt_count);
    }

    fn flush_auth_outbound(self: *Router) Error!void {
        assert(self.actions_len <= self.actions_cap);
        var count: u32 = 0;
        const limit: u32 = self.auth_wa.config.outbound_queue_capacity;
        while (count < limit) : (count += 1) {
            const pkt = self.auth_wa.next_outbound_packet() orelse break;
            const ep = wa_to_endpoint(pkt.remote_addr) orelse continue;
            try self.push_udp_action(.auth_udp, ep, pkt.bytes[0..pkt.len]);
        }
        assert(count <= limit);
    }

    fn flush_direct_outbound(self: *Router) Error!void {
        assert(self.actions_len <= self.actions_cap);
        var count: u32 = 0;
        const limit: u32 = self.direct_wa.config.outbound_queue_capacity;
        while (count < limit) : (count += 1) {
            const pkt = self.direct_wa.next_outbound_packet() orelse break;
            const ep = wa_to_endpoint(pkt.remote_addr) orelse continue;
            try self.push_udp_action(.direct_udp, ep, pkt.bytes[0..pkt.len]);
        }
        assert(count <= limit);
    }

    fn retry_auth_after_cookie(self: *Router, from: dataplane.Ipv4Endpoint) Error!void {
        assert(from.port > 0);
        const peer_pub = self.find_peer_by_auth_endpoint(from) orelse return;
        _ = self.auth_wa.connect(&peer_pub, endpoint_to_wa(from), 0) catch return;
        try self.flush_auth_outbound();
        assert(self.actions_len <= self.actions_cap);
    }

    fn retry_direct_after_cookie(self: *Router, from: dataplane.Ipv4Endpoint) Error!void {
        assert(from.port > 0);
        const peer_pub = self.find_peer_by_direct_endpoint(from) orelse return;
        _ = self.direct_wa.connect(&peer_pub, endpoint_to_wa(from), 0) catch return;
        try self.flush_direct_outbound();
        assert(self.actions_len <= self.actions_cap);
    }

    fn reject_tcp_peer(self: *Router, ip: [4]u8) void {
        assert(ip.len == 4);
        self.invalid_tcp_frames_dropped += 1;
        self.addrlist.ban(ip, self.clock.monotonic_ns) catch {};
        assert(self.invalid_tcp_frames_dropped > 0);
    }

    fn is_validator(self: *const Router, pub_key: *const crypto.PublicKey) bool {
        assert(self.validators_len <= validators_max);
        var idx: u16 = 0;
        while (idx < self.validators_len) : (idx += 1) {
            if (self.validators[idx].node.eql(pub_key)) return true;
        }
        assert(idx == self.validators_len);
        return false;
    }

    fn is_trusted_tcp_ip(self: *const Router, ip: [4]u8) bool {
        assert(self.validators_len <= validators_max);
        if (self.addrlist.status(ip, self.clock.monotonic_ns) == .trusted) return true;
        var idx: u16 = 0;
        while (idx < self.validators_len) : (idx += 1) {
            const val_pk = &self.validators[idx].node;
            if (self.peer_has_ip(val_pk, ip)) return true;
            if (self.discovery.get_ip_by_id(val_pk)) |disc_ip| {
                if (std.mem.eql(u8, &disc_ip, &ip)) return true;
            }
        }
        assert(idx == self.validators_len);
        return false;
    }

    fn peer_has_ip(self: *const Router, pub_key: *const crypto.PublicKey, ip: [4]u8) bool {
        assert(self.peer_table_len <= peer_table_cap);
        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (!entry.occupied or !entry.pub_key.eql(pub_key)) continue;
            if (entry.auth_ep) |ep| {
                if (std.mem.eql(u8, &ep.ip, &ip)) return true;
            }
            if (entry.direct_ep) |ep| {
                if (std.mem.eql(u8, &ep.ip, &ip)) return true;
            }
            return false;
        }
        assert(idx == self.peer_table_len);
        return false;
    }

    fn push_udp_action(
        self: *Router,
        channel: dataplane.UdpChannel,
        to: dataplane.Ipv4Endpoint,
        data: []const u8,
    ) Error!void {
        assert(data.len > 0);
        assert(data.len <= udp_packet_bytes_max);
        if (self.actions_len >= self.actions_cap) return error.ActionQueueFull;

        const tail: u16 = @intCast((@as(u32, self.actions_head) + self.actions_len) %
            self.actions_cap);
        var copy: [udp_packet_bytes_max]u8 = undefined;
        @memcpy(copy[0..data.len], data);
        const len_u16: u16 = @intCast(data.len);
        self.actions[tail] = switch (channel) {
            .auth_udp => .{ .auth_udp_send = .{ .to = to, .len = len_u16, .data = copy } },
            .direct_udp => .{ .direct_udp_send = .{ .to = to, .len = len_u16, .data = copy } },
        };
        self.actions_len += 1;
        assert(self.actions_len <= self.actions_cap);
    }

    fn push_tcp_send_action(
        self: *Router,
        to: dataplane.Ipv4Endpoint,
        frame: []const u8,
    ) Error!void {
        assert(to.port > 0);
        if (self.actions_len >= self.actions_cap) return error.ActionQueueFull;

        const offset = try self.push_payload_bytes(frame);
        const tail: u16 = @intCast((@as(u32, self.actions_head) + self.actions_len) %
            self.actions_cap);
        self.actions[tail] = .{
            .tcp_send = .{
                .to = to,
                .len = @intCast(frame.len),
                .payload_offset = offset,
            },
        };
        self.actions_len += 1;
        assert(self.actions_len <= self.actions_cap);
    }

    fn push_app_message_action(
        self: *Router,
        transport: TransportKind,
        sender: *const crypto.PublicKey,
        payload: []const u8,
    ) Error!void {
        assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
        if (self.actions_len >= self.actions_cap) return error.ActionQueueFull;

        const offset = try self.push_payload_bytes(payload);
        const tail: u16 = @intCast((@as(u32, self.actions_head) + self.actions_len) %
            self.actions_cap);
        self.actions[tail] = .{
            .app_message = .{
                .transport = transport,
                .sender = sender.*,
                .len = @intCast(payload.len),
                .payload_offset = offset,
            },
        };
        self.actions_len += 1;
        assert(self.actions_len <= self.actions_cap);
    }

    fn push_payload_bytes(self: *Router, data: []const u8) Error!u32 {
        assert(self.payload_used <= self.payload_cap);
        const len: u32 = @intCast(data.len);
        if (len > self.payload_cap - self.payload_used) return error.PayloadQueueFull;

        const start: u32 = @intCast((@as(u64, self.payload_head) + self.payload_used) %
            self.payload_cap);
        if (len > 0) {
            const first: u32 = @min(len, self.payload_cap - start);
            @memcpy(self.payload_ring[start .. start + first], data[0..first]);
            if (first < len) {
                @memcpy(self.payload_ring[0 .. len - first], data[first..len]);
            }
        }
        self.payload_used += len;
        assert(self.payload_used <= self.payload_cap);
        return start;
    }

    fn pop_payload_bytes(
        self: *Router,
        expected_offset: u32,
        len: u32,
        out_buf: []u8,
    ) []const u8 {
        assert(expected_offset == self.payload_head);
        assert(len <= self.payload_used);
        assert(len <= out_buf.len);

        if (len > 0) {
            const first: u32 = @min(len, self.payload_cap - self.payload_head);
            @memcpy(out_buf[0..first], self.payload_ring[self.payload_head .. self.payload_head +
                first]);
            if (first < len) {
                @memcpy(out_buf[first..len], self.payload_ring[0 .. len - first]);
            }
        }
        self.payload_head = @intCast((@as(u64, self.payload_head) + len) % self.payload_cap);
        self.payload_used -= len;
        assert(self.payload_used <= self.payload_cap);
        return out_buf[0..len];
    }

    fn register_outstanding_lookup(
        self: *Router,
        lookup_id: u32,
        peer_pub: *const crypto.PublicKey,
        open_discovery: bool,
    ) void {
        assert(self.discovery.lookups_len <= self.discovery.outstanding_lookup_requests.len);
        var idx: u32 = 0;
        while (idx < self.discovery.lookups_len) : (idx += 1) {
            if (self.discovery.outstanding_lookup_requests[idx].lookup_id == lookup_id) return;
        }
        if (self.discovery.lookups_len < self.discovery.outstanding_lookup_requests.len) {
            self.discovery.outstanding_lookup_requests[self.discovery.lookups_len] = .{
                .lookup_id = lookup_id,
                .num_retries = 0,
                .receiver = peer_pub.*,
                .open_discovery = open_discovery,
            };
            self.discovery.lookups_len += 1;
        }
        assert(self.discovery.lookups_len <= self.discovery.outstanding_lookup_requests.len);
    }

    fn record_discovered_peers(
        self: *Router,
        resp: *const peer_discovery.PeerLookupResponse,
    ) void {
        assert(self.discovered_peers_len <= discovered_peers_max);
        if (resp.name_records_len > peer_discovery.peers_in_response_max) return;

        var idx: u8 = 0;
        while (idx < resp.name_records_len) : (idx += 1) {
            const rec = &resp.name_records[idx];
            if (rec.name_record.ip[0] == 0) continue;
            if (!self.allow_private_ips) {
                peer_discovery.validate_ipv4(
                    rec.name_record.ip,
                    self.self_signed_record.name_record.ip,
                ) catch continue;
            }
            const pk = rec.recover_pubkey() catch continue;
            self.upsert_discovered_peer(&pk, rec);
        }
        assert(self.discovered_peers_len <= discovered_peers_max);
    }

    fn upsert_discovered_peer(
        self: *Router,
        pk: *const crypto.PublicKey,
        rec: *const peer_discovery.MonadNameRecord,
    ) void {
        assert(self.discovered_peers_len <= discovered_peers_max);
        var idx: u16 = 0;
        while (idx < self.discovered_peers_len) : (idx += 1) {
            if (self.discovered_peers[idx].pub_key.eql(pk)) {
                self.discovered_peers[idx].record = rec.*;
                return;
            }
        }
        if (self.discovered_peers_len < discovered_peers_max) {
            self.discovered_peers[self.discovered_peers_len] = .{
                .pub_key = pk.*,
                .record = rec.*,
            };
            self.discovered_peers_len += 1;
        }
        assert(self.discovered_peers_len <= discovered_peers_max);
    }

    fn upsert_peer(
        self: *Router,
        pub_key: *const crypto.PublicKey,
        auth_ep: ?dataplane.Ipv4Endpoint,
        direct_ep: ?dataplane.Ipv4Endpoint,
    ) void {
        assert(self.peer_table_len <= peer_table_cap);
        self.clear_conflicting_peer_endpoints(pub_key, auth_ep, direct_ep);
        self.peer_touch_seq += 1;
        const seq = self.peer_touch_seq;

        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (entry.occupied and entry.pub_key.eql(pub_key)) {
                if (auth_ep) |ep| entry.auth_ep = ep;
                if (direct_ep) |ep| entry.direct_ep = ep;
                entry.last_seen_seq = seq;
                return;
            }
        }
        const slot_idx: u16 = if (self.peer_table_len < peer_table_cap) blk: {
            const next = self.peer_table_len;
            self.peer_table_len += 1;
            break :blk next;
        } else self.select_peer_eviction_slot();

        self.peer_table[slot_idx] = .{
            .occupied = true,
            .pub_key = pub_key.*,
            .auth_ep = auth_ep,
            .direct_ep = direct_ep,
            .last_seen_seq = seq,
        };
        assert(self.peer_table_len <= peer_table_cap);
    }

    fn clear_conflicting_peer_endpoints(
        self: *Router,
        pub_key: *const crypto.PublicKey,
        auth_ep: ?dataplane.Ipv4Endpoint,
        direct_ep: ?dataplane.Ipv4Endpoint,
    ) void {
        assert(self.peer_table_len <= peer_table_cap);
        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (!entry.occupied or entry.pub_key.eql(pub_key)) continue;
            if (auth_ep) |aep| {
                if (entry.auth_ep) |existing| {
                    if (endpoint_eql(existing, aep)) entry.auth_ep = null;
                }
            }
            if (direct_ep) |dep| {
                if (entry.direct_ep) |existing| {
                    if (endpoint_eql(existing, dep)) entry.direct_ep = null;
                }
            }
        }
        assert(idx == self.peer_table_len);
    }

    fn select_peer_eviction_slot(self: *const Router) u16 {
        assert(self.peer_table_len == peer_table_cap);
        var victim: ?u16 = null;
        var oldest_seq: u64 = std.math.maxInt(u64);
        var idx: u16 = 0;
        while (idx < peer_table_cap) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (!entry.occupied) return idx;
            if (self.is_validator(&entry.pub_key)) continue;
            if (victim == null or entry.last_seen_seq < oldest_seq) {
                victim = idx;
                oldest_seq = entry.last_seen_seq;
            }
        }
        assert(victim != null);
        return victim.?;
    }

    fn find_peer_by_auth_endpoint(
        self: *const Router,
        ep: dataplane.Ipv4Endpoint,
    ) ?crypto.PublicKey {
        assert(self.peer_table_len <= peer_table_cap);
        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (!entry.occupied) continue;
            if (entry.auth_ep) |aep| {
                if (endpoint_eql(aep, ep)) return entry.pub_key;
            }
        }
        assert(idx == self.peer_table_len);
        return null;
    }

    fn find_peer_by_direct_endpoint(
        self: *const Router,
        ep: dataplane.Ipv4Endpoint,
    ) ?crypto.PublicKey {
        assert(self.peer_table_len <= peer_table_cap);
        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (!entry.occupied) continue;
            if (entry.direct_ep) |dep| {
                if (endpoint_eql(dep, ep)) return entry.pub_key;
            }
        }
        assert(idx == self.peer_table_len);
        return null;
    }

    fn lookup_auth_endpoint(
        self: *const Router,
        pub_key: *const crypto.PublicKey,
    ) ?dataplane.Ipv4Endpoint {
        assert(self.peer_table_len <= peer_table_cap);
        var idx: u16 = 0;
        while (idx < self.peer_table_len) : (idx += 1) {
            const entry = &self.peer_table[idx];
            if (entry.occupied and entry.pub_key.eql(pub_key)) {
                if (entry.auth_ep) |ep| return ep;
            }
        }
        if (self.discovery.get_name_record(pub_key)) |rec| {
            const sock = rec.name_record.authenticated_udp_socket();
            return .{ .ip = sock.ip, .port = sock.port };
        }
        assert(idx == self.peer_table_len);
        return null;
    }

    fn resolve_discovery_endpoint_opt(
        self: *const Router,
        target: *const crypto.PublicKey,
        sender: ?*const crypto.PublicKey,
        sender_ep: ?dataplane.Ipv4Endpoint,
        fallback: ?peer_discovery.SocketAddrV4,
    ) ?dataplane.Ipv4Endpoint {
        assert(target.compressed[0] == 0x02 or target.compressed[0] == 0x03);
        if (sender) |snd| {
            if (sender_ep) |sep| {
                assert(sep.port > 0);
                if (target.eql(snd)) return sep;
            }
        }
        if (self.lookup_auth_endpoint(target)) |ep| return ep;
        if (fallback) |sock| {
            if (sock.port == 0) return null;
            return .{ .ip = sock.ip, .port = sock.port };
        }
        return null;
    }

    fn validate_endpoint(self: *const Router, ep: dataplane.Ipv4Endpoint) Error!void {
        assert(self.self_signed_record.name_record.ports_len >= 2);
        if (ep.port == 0) return error.InvalidEndpoint;
        if (!self.allow_private_ips) {
            peer_discovery.validate_ipv4(
                ep.ip,
                self.self_signed_record.name_record.ip,
            ) catch return error.DisallowedEndpoint;
        }
        assert(ep.port > 0);
    }

    fn is_blocked_endpoint(self: *const Router, ep: dataplane.Ipv4Endpoint) bool {
        assert(self.actions_len <= self.actions_cap);
        if (ep.port == 0) return true;
        if (self.addrlist.status(ep.ip, self.clock.monotonic_ns) == .banned) return true;
        if (!self.allow_private_ips) {
            peer_discovery.validate_ipv4(
                ep.ip,
                self.self_signed_record.name_record.ip,
            ) catch return true;
        }
        assert(ep.port > 0);
        return false;
    }
};

fn validate_router_config(config: *const RouterConfig) !void {
    assert(@intFromPtr(config) != 0);
    if (config.action_queue_cap == 0) return error.InvalidConfig;
    if (config.payload_bytes_max == 0) return error.InvalidConfig;
    const payload_limit = raptorcast.message.message_bytes_max - tcp_frame_overhead_bytes;
    if (config.payload_bytes_max > payload_limit) {
        return error.InvalidConfig;
    }
    if (config.v0_segment_len < raptorcast.packet.v0_min_segment_len) return error.InvalidConfig;
    if (config.v0_segment_len > v0_segment_len_max) return error.InvalidConfig;
    if (config.max_age_ms == 0) return error.InvalidConfig;
    try config.self_record.validate();
    assert(config.action_queue_cap > 0);
}

fn init_subsystems(
    target: *Router,
    gpa: std.mem.Allocator,
    clock: *stdx.Clock,
    prng: *stdx.Prng,
    config: *const RouterConfig,
) !void {
    assert(config.payload_bytes_max > 0);
    target.auth_wa_prng = prng.fork();
    target.direct_wa_prng = prng.fork();
    try target.auth_wa.init(gpa, .{
        .config = config.wireauth_config,
        .local_static_key = config.self_kp,
        .clock = clock,
        .prng = &target.auth_wa_prng,
    });
    try target.direct_wa.init(gpa, .{
        .config = config.wireauth_config,
        .local_static_key = config.self_kp,
        .clock = clock,
        .prng = &target.direct_wa_prng,
    });

    const lean_max_frag: u16 = @min(
        leanudp.default_fragment_bytes_max,
        @min(config.v0_segment_len, udp_packet_bytes_max - wireauth_data_hdr_bytes),
    );
    const lean_msg_max: u32 = config.payload_bytes_max + rlp_envelope_overhead_bytes;
    target.lean_enc = leanudp.Encoder.init(.{
        .max_fragment_bytes = lean_max_frag,
        .message_bytes_max = lean_msg_max,
    });
    try target.lean_dec.init(gpa, .{
        .dedicated_slots = 4,
        .priority_slots = 8,
        .regular_slots = 8,
        .max_fragment_bytes = leanudp.default_fragment_bytes_max,
        .message_bytes_max = lean_msg_max,
        .message_timeout_ns = leanudp.default_message_timeout_ns,
        .seed = prng.int(u64),
    });

    try target.udp_state.init(gpa, make_udp_state_config(config));
    target.udp_state.set_signature_cache_seed(prng.next_u64());
    const pkt_cap: u16 = @max(
        @as(u16, 64),
        @as(u16, @intCast(@min(@as(u32, 2048), (config.payload_bytes_max / 960 + 2) * 3))),
    );
    const arena_bytes: u32 = @max(config.payload_bytes_max * 4, 256 * 1024);
    try target.scratch.init(gpa, .{
        .packet_cap = pkt_cap,
        .segment_len_max = raptorcast.packet.v0_max_segment_len,
        .raptor_arena_bytes = arena_bytes,
        .merkle_depth_cap = 10,
        .group_nodes_cap = validators_max,
    });

    const pd_opts = make_discovery_options(target, clock, prng);
    try target.discovery.init(gpa, &pd_opts);
    try target.addrlist.init(gpa, .{
        .entries_max = 256,
        .ban_duration_ns = dataplane.addrlist.default_ban_duration_ns,
    });
    assert(target.lean_enc.max_fragment_bytes <= udp_packet_bytes_max - wireauth_data_hdr_bytes);
}

fn init_buffers(
    target: *Router,
    gpa: std.mem.Allocator,
    config: *const RouterConfig,
) !void {
    assert(config.action_queue_cap > 0);
    const router_buf_len: u32 = config.payload_bytes_max + rlp_envelope_overhead_bytes;
    const tcp_buf_len: u32 = config.payload_bytes_max + tcp_frame_overhead_bytes;
    const payload_cap: u32 = tcp_buf_len * 4;
    const lean_wire_len: u32 = router_buf_len +
        @as(u32, leanudp.fragments_max) * @as(u32, leanudp.header_bytes);

    target.actions = try gpa.alloc(RouterAction, config.action_queue_cap);
    target.actions_head = 0;
    target.actions_len = 0;
    target.actions_cap = config.action_queue_cap;

    target.payload_ring = try gpa.alloc(u8, payload_cap);
    target.payload_head = 0;
    target.payload_used = 0;
    target.payload_cap = payload_cap;

    target.lean_wire_buf = try gpa.alloc(u8, lean_wire_len);
    target.lean_frags_buf = try gpa.alloc([]const u8, leanudp.fragments_max);
    target.lean_decode_buf = try gpa.alloc(u8, router_buf_len);
    target.router_msg_buf = try gpa.alloc(u8, router_buf_len);
    target.tcp_frame_buf = try gpa.alloc(u8, tcp_buf_len);
    assert(target.actions.len == config.action_queue_cap);
}

fn init_tables_and_counters(target: *Router) void {
    assert(@intFromPtr(target) != 0);
    target.validators_len = 0;
    target.current_epoch = 1;
    target.peer_table_len = 0;
    target.peer_touch_seq = 0;
    target.discovered_peers_len = 0;
    target.tcp_sig_rate_limiter = peer_discovery.TokenBucket.init(
        tcp_sig_verifications_per_sec,
        target.clock.monotonic_ns,
    );
    target.pings_received = 0;
    target.pongs_received = 0;
    target.last_pong_id = 0;
    target.lookup_requests_received = 0;
    target.lookup_responses_received = 0;
    target.invalid_tcp_frames_dropped = 0;

    var idx: u16 = 0;
    while (idx < peer_table_cap) : (idx += 1) {
        target.peer_table[idx].occupied = false;
        target.peer_table[idx].last_seen_seq = 0;
    }
    assert(idx == peer_table_cap);
}

fn make_udp_state_config(config: *const RouterConfig) raptorcast.UdpStateConfig {
    assert(config.max_age_ms > 0);
    const arena_bytes: u32 = @max(config.payload_bytes_max * 4, 256 * 1024);
    const tier = raptorcast.decoding.TierPoolConfig{
        .slot_cap = 4,
        .min_slots_per_author = 2,
        .max_bytes_per_author = @as(u64, arena_bytes) * 2,
        .max_total_bytes = @as(u64, arena_bytes) * 4,
        .slot_arena_bytes = arena_bytes,
        .staging_symbols_cap = 16,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
    assert(tier.slot_cap == 4);
    return .{
        .self_id = config.self_kp.public_key,
        .max_age_ms = config.max_age_ms,
        .sig_cache_cap = 1024,
        .sig_rate_limit_per_sec = 5000,
        .round_info = .{
            .primary_slots_cap = 16,
            .secondary_slots_cap = 16,
            .author_quota_cap = 16,
            .assignment_nodes_cap = 16,
            .assignment_chunks_cap = 128,
        },
        .decoder_cache = .{
            .udp_message_max_age_ms = config.max_age_ms,
            .recently_decoded_cap = 16,
            .recently_decoded_seen_esis_cap = 128,
            .broadcast_tier = tier,
            .validator_tier = tier,
            .p2p_tier = tier,
        },
        .verify_scratch = .{
            .packet_cap = 1,
            .segment_len_max = raptorcast.packet.v0_max_segment_len,
            .raptor_arena_bytes = arena_bytes,
            .merkle_depth_cap = 10,
            .group_nodes_cap = validators_max,
        },
        .decoded_buf_bytes = config.payload_bytes_max + rlp_envelope_overhead_bytes +
            raptorcast.packet.v0_max_segment_len,
    };
}

fn make_discovery_options(
    target: *const Router,
    clock: *const stdx.Clock,
    prng: *stdx.Prng,
) peer_discovery.PeerDiscovery.InitOptions {
    assert(target.self_signed_record.name_record.ports_len >= 2);
    var disc_prng = prng.fork();
    const seed = disc_prng.int(u64);
    assert(clock.monotonic_ns <= std.math.maxInt(u64));
    return .{
        .self_id = target.self_kp.public_key,
        .self_record = target.self_signed_record,
        .current_round = 1,
        .current_epoch = 1,
        .refresh_period_ms = 120_000,
        .request_timeout_ms = 5_000,
        .unresponsive_prune_threshold = 2,
        .last_participation_prune_threshold = 50,
        .min_num_peers = 1,
        .max_num_peers = 64,
        .max_group_size = 16,
        .enable_publisher = false,
        .enable_client = true,
        .ping_rate_limit_per_sec = 50,
        .peer_lookup_rate_limit_per_sec = 50,
        .peers_capacity = 64,
        .pending_capacity = 64,
        .lookups_capacity = 32,
        .validators_per_epoch_capacity = validators_max,
        .actions_capacity = 64,
        .clock = clock,
        .prng_seed = seed,
    };
}

fn unwrap_app_payload(payload_rlp: []const u8) rlp.RlpError![]const u8 {
    assert(payload_rlp.len > 0);
    if (payload_rlp[0] >= 0xc0) {
        assert(payload_rlp[0] >= 0xc0);
        return payload_rlp;
    }
    var dec = rlp.Decoder.init(payload_rlp);
    const bytes = try dec.decode_bytes();
    try dec.expect_eof();
    return bytes;
}

fn endpoint_to_wa(ep: dataplane.Ipv4Endpoint) wireauth.SocketAddr {
    assert(ep.port > 0);
    const addr = wireauth.SocketAddr{ .ip = .{ .v4 = ep.ip }, .port = ep.port };
    assert(addr.port == ep.port);
    return addr;
}

fn wa_to_endpoint(addr: wireauth.SocketAddr) ?dataplane.Ipv4Endpoint {
    assert(addr.port <= std.math.maxInt(u16));
    return switch (addr.ip) {
        .v4 => |ip| blk: {
            assert(ip.len == 4);
            break :blk dataplane.Ipv4Endpoint{ .ip = ip, .port = addr.port };
        },
        .v6 => null,
    };
}

fn endpoint_eql(a: dataplane.Ipv4Endpoint, b: dataplane.Ipv4Endpoint) bool {
    assert(a.ip.len == 4);
    assert(b.ip.len == 4);
    return a.port == b.port and std.mem.eql(u8, &a.ip, &b.ip);
}

const TestPair = struct {
    clock: stdx.Clock,
    prng_a: stdx.Prng,
    prng_b: stdx.Prng,
    router_a: Router,
    router_b: Router,
    ep_a_auth: dataplane.Ipv4Endpoint,
    ep_b_auth: dataplane.Ipv4Endpoint,
    ep_a_direct: dataplane.Ipv4Endpoint,
    ep_b_direct: dataplane.Ipv4Endpoint,
    ep_a_tcp: dataplane.Ipv4Endpoint,
    ep_b_tcp: dataplane.Ipv4Endpoint,
    b_auth_app: [4096]u8,
    b_auth_app_len: u32,
    b_direct_app: [4096]u8,
    b_direct_app_len: u32,
    b_tcp_app: [4096]u8,
    b_tcp_app_len: u32,
    pop_buf: [8192]u8,
};

fn init_test_pair(pair: *TestPair, gpa: std.mem.Allocator) !void {
    try init_test_pair_with_limit(pair, gpa, 16 * 1024);
    assert(pair.router_a.payload_bytes_max == 16 * 1024);
    assert(pair.router_b.payload_bytes_max == 16 * 1024);
}

fn init_test_pair_with_limit(
    pair: *TestPair,
    gpa: std.mem.Allocator,
    payload_limit: u32,
) !void {
    assert(@intFromPtr(pair) != 0);
    assert(payload_limit > 0);
    pair.clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 1_000_000 });
    pair.prng_a = stdx.Prng.from_seed(0xA11CE);
    pair.prng_b = stdx.Prng.from_seed(0xB0B0B);
    pair.ep_a_auth = dataplane.Ipv4Endpoint.loopback(18001);
    pair.ep_b_auth = dataplane.Ipv4Endpoint.loopback(18101);
    pair.ep_a_direct = dataplane.Ipv4Endpoint.loopback(18002);
    pair.ep_b_direct = dataplane.Ipv4Endpoint.loopback(18102);
    pair.ep_a_tcp = dataplane.Ipv4Endpoint.loopback(18000);
    pair.ep_b_tcp = dataplane.Ipv4Endpoint.loopback(18100);
    pair.b_auth_app_len = 0;
    pair.b_direct_app_len = 0;
    pair.b_tcp_app_len = 0;

    const kp_a = crypto.KeyPair.generate(&pair.prng_a);
    const kp_b = crypto.KeyPair.generate(&pair.prng_b);
    const rec_a = try peer_discovery.NameRecord.init(.{
        .ip = .{ 127, 0, 0, 1 },
        .tcp_port = pair.ep_a_tcp.port,
        .udp_port = pair.ep_a_auth.port,
        .authenticated_udp_port = pair.ep_a_auth.port,
        .direct_udp_port = pair.ep_a_direct.port,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const rec_b = try peer_discovery.NameRecord.init(.{
        .ip = .{ 127, 0, 0, 1 },
        .tcp_port = pair.ep_b_tcp.port,
        .udp_port = pair.ep_b_auth.port,
        .authenticated_udp_port = pair.ep_b_auth.port,
        .direct_udp_port = pair.ep_b_direct.port,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    try pair.router_a.init(gpa, &pair.clock, &pair.prng_a, .{
        .self_kp = kp_a,
        .self_record = rec_a,
        .wireauth_config = wireauth.Config.default_small(),
        .allow_private_ips = true,
        .v0_segment_len = 1360,
        .max_age_ms = 10_000,
        .action_queue_cap = 128,
        .payload_bytes_max = payload_limit,
    });
    try pair.router_b.init(gpa, &pair.clock, &pair.prng_b, .{
        .self_kp = kp_b,
        .self_record = rec_b,
        .wireauth_config = wireauth.Config.default_small(),
        .allow_private_ips = true,
        .v0_segment_len = 1360,
        .max_age_ms = 10_000,
        .action_queue_cap = 128,
        .payload_bytes_max = payload_limit,
    });
    assert(pair.router_a.actions_cap == 128);
}

fn pump_test_pair(pair: *TestPair) !void {
    assert(@intFromPtr(pair) != 0);
    var rounds: u32 = 0;
    while (rounds < 64) : (rounds += 1) {
        var moved = false;
        while (pair.router_a.pop_action(&pair.pop_buf)) |act| {
            moved = true;
            try deliver_from_a(pair, act);
        }
        while (pair.router_b.pop_action(&pair.pop_buf)) |act| {
            moved = true;
            try deliver_from_b(pair, act);
        }
        if (!moved) break;
    }
    assert(rounds < 64);
}

fn deliver_from_a(pair: *TestPair, act: PoppedAction) !void {
    assert(@intFromPtr(pair) != 0);
    var pkt_copy: [udp_packet_bytes_max]u8 = undefined;
    switch (act) {
        .auth_udp_send => |s| {
            @memcpy(pkt_copy[0..s.data.len], s.data);
            try pair.router_b.on_auth_udp_recv(pair.ep_a_auth, pkt_copy[0..s.data.len]);
        },
        .direct_udp_send => |s| {
            @memcpy(pkt_copy[0..s.data.len], s.data);
            try pair.router_b.on_direct_udp_recv(pair.ep_a_direct, pkt_copy[0..s.data.len]);
        },
        .tcp_send => |s| {
            try pair.router_b.on_tcp_frame(pair.ep_a_tcp, s.data);
        },
        .app_message => {},
    }
    assert(pair.b_direct_app_len <= pair.b_direct_app.len);
}

fn deliver_from_b(pair: *TestPair, act: PoppedAction) !void {
    assert(@intFromPtr(pair) != 0);
    var pkt_copy: [udp_packet_bytes_max]u8 = undefined;
    switch (act) {
        .auth_udp_send => |s| {
            @memcpy(pkt_copy[0..s.data.len], s.data);
            try pair.router_a.on_auth_udp_recv(pair.ep_b_auth, pkt_copy[0..s.data.len]);
        },
        .direct_udp_send => |s| {
            @memcpy(pkt_copy[0..s.data.len], s.data);
            try pair.router_a.on_direct_udp_recv(pair.ep_b_direct, pkt_copy[0..s.data.len]);
        },
        .tcp_send => |s| {
            try pair.router_a.on_tcp_frame(pair.ep_b_tcp, s.data);
        },
        .app_message => |m| {
            assert(m.sender.eql(&pair.router_a.self_kp.public_key));
            switch (m.transport) {
                .auth_udp => {
                    @memcpy(pair.b_auth_app[0..m.payload.len], m.payload);
                    pair.b_auth_app_len = @intCast(m.payload.len);
                },
                .direct_udp => {
                    @memcpy(pair.b_direct_app[0..m.payload.len], m.payload);
                    pair.b_direct_app_len = @intCast(m.payload.len);
                },
                .tcp => {
                    @memcpy(pair.b_tcp_app[0..m.payload.len], m.payload);
                    pair.b_tcp_app_len = @intCast(m.payload.len);
                },
            }
        },
    }
    assert(pair.b_auth_app_len <= pair.b_auth_app.len);
}

test "two Routers exchange PeerDiscovery, V0 App, DirectUDP LeanUDP, and TCP under sealed alloc" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const pair = try gpa.create(TestPair);
    try init_test_pair(pair, gpa);
    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    const vals = [_]raptorcast.ValidatorStake{
        .{ .node = pair.router_a.self_kp.public_key, .stake = 100 },
        .{ .node = pair.router_b.self_kp.public_key, .stake = 100 },
    };
    try pair.router_a.set_validators(1, &vals);
    try pair.router_b.set_validators(1, &vals);

    try pair.router_a.dial_auth_peer(&pair.router_b.self_kp.public_key, pair.ep_b_auth);
    try pair.router_a.dial_direct_peer(&pair.router_b.self_kp.public_key, pair.ep_b_direct);
    try pump_test_pair(pair);
    try std.testing.expect(pair.router_a.has_auth_session(&pair.router_b.self_kp.public_key));
    try std.testing.expect(pair.router_a.has_direct_session(&pair.router_b.self_kp.public_key));

    try pair.router_a.send_ping(&pair.router_b.self_kp.public_key, pair.ep_b_auth, 1337);
    try pump_test_pair(pair);
    try std.testing.expect(pair.router_a.pongs_received >= 1);
    try std.testing.expect(pair.router_b.pings_received >= 1);
    try std.testing.expect(pair.router_a.discovery.routing_entries().len >= 1);
    try std.testing.expect(pair.router_b.discovery.routing_entries().len >= 1);

    try pair.router_a.send_peer_lookup(
        &pair.router_b.self_kp.public_key,
        pair.ep_b_auth,
        43,
        &pair.router_b.self_kp.public_key,
        true,
    );
    try pump_test_pair(pair);
    try std.testing.expect(pair.router_a.lookup_responses_received >= 1);
    try std.testing.expect(pair.router_a.discovered_peers_slice().len >= 1);

    const v0_payload = "monad-router-auth-udp-v0-app-payload";
    try pair.router_a.send_v0_app(&pair.router_b.self_kp.public_key, pair.ep_b_auth, v0_payload);
    try pump_test_pair(pair);
    try std.testing.expectEqualStrings(v0_payload, pair.b_auth_app[0..pair.b_auth_app_len]);

    var direct_payload: [2400]u8 = undefined;
    for (&direct_payload, 0..) |*byte, idx| {
        byte.* = @truncate((idx * 17) ^ 0x5A);
    }
    try pair.router_a.send_direct_app(
        &pair.router_b.self_kp.public_key,
        pair.ep_b_direct,
        &direct_payload,
    );
    try pump_test_pair(pair);
    try std.testing.expectEqualSlices(
        u8,
        &direct_payload,
        pair.b_direct_app[0..pair.b_direct_app_len],
    );

    const tcp_payload = "monad-router-signed-tcp-app-payload";
    try pair.router_a.send_tcp_app(pair.ep_b_tcp, tcp_payload);
    try pump_test_pair(pair);
    try std.testing.expectEqualStrings(tcp_payload, pair.b_tcp_app[0..pair.b_tcp_app_len]);

    const bad_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 99 }, .port = 19999 };
    var bad_frame = [_]u8{0xAA} ** 80;
    try std.testing.expectError(
        error.InvalidTcpFrame,
        pair.router_b.on_tcp_frame(bad_ep, &bad_frame),
    );
    try std.testing.expectEqual(@as(u64, 1), pair.router_b.invalid_tcp_frames_dropped);
    try std.testing.expectEqual(
        dataplane.AddrStatus.banned,
        pair.router_b.addrlist.status(bad_ep.ip, pair.clock.monotonic_ns),
    );
    pair.clock.advance_ms(100);
    try pair.router_a.tick();
    try pair.router_b.tick();
}

test "DirectUDP drops control-plane messages and allow_private_ips=false rejects loopback" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const pair = try gpa.create(TestPair);
    try init_test_pair(pair, gpa);
    static_alloc.seal();

    try pair.router_a.dial_direct_peer(&pair.router_b.self_kp.public_key, pair.ep_b_direct);
    try pump_test_pair(pair);
    try std.testing.expect(pair.router_a.has_direct_session(&pair.router_b.self_kp.public_key));

    var rlp_buf: [64]u8 = undefined;
    const ctrl_msg = try raptorcast.message.encode_router_bytes_payload(
        .peer_discovery,
        "ctrl-over-direct",
        &rlp_buf,
    );
    var wire: [128]u8 = undefined;
    var frags: [4][]const u8 = undefined;
    const cnt = try pair.router_a.lean_enc.encode_next(ctrl_msg, &wire, &frags);
    try std.testing.expectEqual(@as(u16, 1), cnt);

    var pkt: [udp_packet_bytes_max]u8 = undefined;
    const total = wireauth_data_hdr_bytes + frags[0].len;
    @memcpy(pkt[wireauth_data_hdr_bytes..total], frags[0]);
    try pair.router_a.direct_wa.encrypt_packet_by_public_key(
        &pair.router_b.self_kp.public_key,
        pkt[0..total],
    );
    try pair.router_b.on_direct_udp_recv(pair.ep_a_direct, pkt[0..total]);
    try pump_test_pair(pair);
    try std.testing.expectEqual(@as(u32, 0), pair.b_direct_app_len);

    pair.router_a.allow_private_ips = false;
    pair.router_a.self_signed_record.name_record.ip = .{ 64, 31, 29, 190 };
    try std.testing.expectError(
        error.DisallowedEndpoint,
        pair.router_a.dial_auth_peer(&pair.router_b.self_kp.public_key, pair.ep_b_auth),
    );
}

test "Router rejects v0_segment_len > 1468 and accepts 1468" {
    const backing = try std.testing.allocator.alloc(u8, 12 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    var clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 1_000_000 });
    var prng = stdx.Prng.from_seed(0xC0FFEE);
    const kp = crypto.KeyPair.generate(&prng);
    const rec = try peer_discovery.NameRecord.init(.{
        .ip = .{ 127, 0, 0, 1 },
        .tcp_port = 18000,
        .udp_port = 18001,
        .authenticated_udp_port = 18001,
        .direct_udp_port = 18002,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const router = try gpa.create(Router);
    try std.testing.expectError(
        error.InvalidConfig,
        router.init(gpa, &clock, &prng, .{
            .self_kp = kp,
            .self_record = rec,
            .wireauth_config = wireauth.Config.default_small(),
            .allow_private_ips = true,
            .v0_segment_len = 1472,
            .max_age_ms = 10_000,
            .action_queue_cap = 64,
            .payload_bytes_max = 16 * 1024,
        }),
    );
    try router.init(gpa, &clock, &prng, .{
        .self_kp = kp,
        .self_record = rec,
        .wireauth_config = wireauth.Config.default_small(),
        .allow_private_ips = true,
        .v0_segment_len = 1468,
        .max_age_ms = 10_000,
        .action_queue_cap = 64,
        .payload_bytes_max = 16 * 1024,
    });
    try std.testing.expectEqual(@as(u16, 1468), router.v0_segment_len);
}

test "Router ignores unsolicited PeerLookupResponse and enforces TCP message and size checks" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const pair = try gpa.create(TestPair);
    try init_test_pair(pair, gpa);
    static_alloc.seal();

    try pair.router_a.dial_auth_peer(&pair.router_b.self_kp.public_key, pair.ep_b_auth);
    try pump_test_pair(pair);

    var unsolicited: peer_discovery.PeerLookupResponse = undefined;
    peer_discovery.PeerLookupResponse.init_empty(
        &unsolicited,
        9999,
        &pair.router_b.self_kp.public_key,
    );
    unsolicited.name_records[0] = pair.router_b.self_signed_record;
    unsolicited.name_records_len = 1;
    const msg = peer_discovery.PeerDiscoveryMessage{ .peer_lookup_response = unsolicited };
    try pair.router_b.send_peer_discovery_v0(
        &pair.router_a.self_kp.public_key,
        pair.ep_a_auth,
        &msg,
    );
    try pump_test_pair(pair);
    try std.testing.expectEqual(@as(usize, 0), pair.router_a.discovered_peers_slice().len);

    var ctrl_rlp: [64]u8 = undefined;
    const ctrl_msg = try raptorcast.message.encode_router_bytes_payload(
        .peer_discovery,
        "disallowed-tcp",
        &ctrl_rlp,
    );
    var ctrl_frame_buf: [256]u8 = undefined;
    const ctrl_frame = try raptorcast.message.encode_tcp_frame(
        &pair.router_a.self_kp,
        ctrl_msg,
        &ctrl_frame_buf,
    );
    const bad_type_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 50 }, .port = 19050 };
    try std.testing.expectError(
        error.DisallowedTcpMessageType,
        pair.router_b.on_tcp_frame(bad_type_ep, ctrl_frame),
    );
    try std.testing.expectEqual(
        dataplane.AddrStatus.banned,
        pair.router_b.addrlist.status(bad_type_ep.ip, pair.clock.monotonic_ns),
    );

    const big_payload = try std.testing.allocator.alloc(u8, 17 * 1024);
    defer std.testing.allocator.free(big_payload);
    @memset(big_payload, 0x42);
    const big_router_buf = try std.testing.allocator.alloc(u8, 18 * 1024);
    defer std.testing.allocator.free(big_router_buf);
    const big_frame_buf = try std.testing.allocator.alloc(u8, 18 * 1024 + 128);
    defer std.testing.allocator.free(big_frame_buf);

    const big_router_msg = try raptorcast.message.encode_router_bytes_payload(
        .app,
        big_payload,
        big_router_buf,
    );
    const big_frame = try raptorcast.message.encode_tcp_frame(
        &pair.router_a.self_kp,
        big_router_msg,
        big_frame_buf,
    );
    const big_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 51 }, .port = 19051 };
    try std.testing.expectError(
        error.PayloadTooLarge,
        pair.router_b.on_tcp_frame(big_ep, big_frame),
    );
    try std.testing.expectEqual(
        dataplane.AddrStatus.banned,
        pair.router_b.addrlist.status(big_ep.ip, pair.clock.monotonic_ns),
    );
}

test "Router enforces TCP signature rate limit for untrusted IPs while allowing validators" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const pair = try gpa.create(TestPair);
    try init_test_pair(pair, gpa);
    static_alloc.seal();

    const vals = [_]raptorcast.ValidatorStake{
        .{ .node = pair.router_a.self_kp.public_key, .stake = 100 },
        .{ .node = pair.router_b.self_kp.public_key, .stake = 100 },
    };
    try pair.router_b.set_validators(2, &vals);
    try std.testing.expectEqual(@as(u64, 2), pair.router_b.discovery.current_epoch);
    try pair.router_b.addrlist.add_trusted(pair.ep_a_tcp.ip);

    var rlp_buf: [64]u8 = undefined;
    const ok_msg = try raptorcast.message.encode_router_bytes_payload(.app, "ok", &rlp_buf);
    var frame_buf: [256]u8 = undefined;
    const ok_frame = try raptorcast.message.encode_tcp_frame(
        &pair.router_a.self_kp,
        ok_msg,
        &frame_buf,
    );

    pair.router_b.tcp_sig_rate_limiter.units = 0;
    const untrusted_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 77 }, .port = 19077 };
    try std.testing.expectError(
        error.RateLimited,
        pair.router_b.on_tcp_frame(untrusted_ep, ok_frame),
    );
    try pair.router_b.on_tcp_frame(pair.ep_a_tcp, ok_frame);
}

test "SEC-007: replaying validator TCP frame from attacker IP never grants TCP trust" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const pair = try gpa.create(TestPair);
    try init_test_pair(pair, gpa);
    static_alloc.seal();

    const vals = [_]raptorcast.ValidatorStake{
        .{ .node = pair.router_a.self_kp.public_key, .stake = 100 },
        .{ .node = pair.router_b.self_kp.public_key, .stake = 100 },
    };
    try pair.router_b.set_validators(1, &vals);

    var rlp_buf: [64]u8 = undefined;
    const msg = try raptorcast.message.encode_router_bytes_payload(.app, "val-tcp", &rlp_buf);
    var frame_buf: [256]u8 = undefined;
    const val_frame = try raptorcast.message.encode_tcp_frame(
        &pair.router_a.self_kp,
        msg,
        &frame_buf,
    );

    const attacker_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 88 }, .port = 19088 };
    pair.router_b.tcp_sig_rate_limiter.units = peer_discovery.TokenBucket.ns_per_sec;
    try std.testing.expect(!pair.router_b.is_trusted_tcp_ip(attacker_ep.ip));
    try pair.router_b.on_tcp_frame(attacker_ep, val_frame);
    try std.testing.expect(!pair.router_b.is_trusted_tcp_ip(attacker_ep.ip));
    try std.testing.expectEqual(@as(u16, 0), pair.router_b.peer_table_len);
    try std.testing.expectError(
        error.RateLimited,
        pair.router_b.on_tcp_frame(attacker_ep, val_frame),
    );
}

test "NEW-P2-1: exact payload_bytes_max app payload succeeds on Auth UDP, Direct UDP, and TCP" {
    const backing = try std.testing.allocator.alloc(u8, 20 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(backing);
    const gpa = static_alloc.allocator();

    const exact_max: u32 = 4096;
    const pair = try gpa.create(TestPair);
    try init_test_pair_with_limit(pair, gpa, exact_max);
    static_alloc.seal();

    try pair.router_a.dial_auth_peer(&pair.router_b.self_kp.public_key, pair.ep_b_auth);
    try pair.router_a.dial_direct_peer(&pair.router_b.self_kp.public_key, pair.ep_b_direct);
    try pump_test_pair(pair);

    var exact_payload: [exact_max]u8 = undefined;
    for (&exact_payload, 0..) |*byte, idx| {
        byte.* = @truncate((idx * 29) ^ 0x3C);
    }

    try pair.router_a.send_v0_app(
        &pair.router_b.self_kp.public_key,
        pair.ep_b_auth,
        &exact_payload,
    );
    try pump_test_pair(pair);
    try std.testing.expectEqualSlices(u8, &exact_payload, pair.b_auth_app[0..pair.b_auth_app_len]);

    try pair.router_a.send_direct_app(
        &pair.router_b.self_kp.public_key,
        pair.ep_b_direct,
        &exact_payload,
    );
    try pump_test_pair(pair);
    try std.testing.expectEqualSlices(
        u8,
        &exact_payload,
        pair.b_direct_app[0..pair.b_direct_app_len],
    );

    try pair.router_a.send_tcp_app(pair.ep_b_tcp, &exact_payload);
    try pump_test_pair(pair);
    try std.testing.expectEqualSlices(u8, &exact_payload, pair.b_tcp_app[0..pair.b_tcp_app_len]);
    try std.testing.expectEqual(
        dataplane.AddrStatus.unknown,
        pair.router_b.addrlist.status(pair.ep_a_tcp.ip, pair.clock.monotonic_ns),
    );

    // Confirm payload_bytes_max + 1 is still rejected and bans the TCP peer.
    var over_payload: [exact_max + 1]u8 = [_]u8{0x77} ** (exact_max + 1);
    var over_rlp_buf: [exact_max + 128]u8 = undefined;
    const over_msg = try raptorcast.message.encode_router_bytes_payload(
        .app,
        &over_payload,
        &over_rlp_buf,
    );
    var over_frame_buf: [exact_max + 256]u8 = undefined;
    const over_frame = try raptorcast.message.encode_tcp_frame(
        &pair.router_a.self_kp,
        over_msg,
        &over_frame_buf,
    );
    const over_ep = dataplane.Ipv4Endpoint{ .ip = .{ 127, 0, 0, 89 }, .port = 19089 };
    try std.testing.expectError(
        error.PayloadTooLarge,
        pair.router_b.on_tcp_frame(over_ep, over_frame),
    );
    try std.testing.expectEqual(
        dataplane.AddrStatus.banned,
        pair.router_b.addrlist.status(over_ep.ip, pair.clock.monotonic_ns),
    );
}
