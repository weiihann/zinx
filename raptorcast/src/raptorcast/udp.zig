const std = @import("std");
const stdx = @import("stdx");
const merkle = @import("merkle");
const raptor = @import("raptor");
const crypto = @import("crypto");
const assigner = @import("assigner.zig");
const packet = @import("packet.zig");
const message = @import("message.zig");
const round_info = @import("round_info.zig");
const decoding = @import("decoding.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const signature_cache_default_cap: u16 = 10_000;
pub const signature_cache_probe_max: u32 = 16;
pub const max_num_packets: u16 = packet.max_num_packets;

comptime {
    comptime_assert(signature_cache_default_cap == 10_000);
    comptime_assert(signature_cache_probe_max == 16);
    comptime_assert(max_num_packets == 65535);
}

const SignatureCacheEntry = struct {
    active: bool,
    is_v1: bool,
    hash: u64,
    key: packet.SignedOverData,
    author: crypto.PublicKey,
    lru_tick: u64,
};

pub const SigVerifyError = error{
    RateLimited,
    InvalidSignature,
    RecoveryFailed,
};

/// Bounded O(1) open-addressed static LRU signature cache with per-second token-bucket limiting.
pub const SignatureCache = struct {
    entries: []SignatureCacheEntry,
    table_mask: u32,
    probe_limit: u32,
    count: u32,
    hash_seed: u64,
    lru_clock: u64,
    rate_limit_per_sec: u32,
    window_sec: u64,
    window_count: u32,
    hits_count: u64,
    misses_count: u64,
    rate_limited_count: u64,

    pub const VerifyResult = struct {
        author: crypto.PublicKey,
        from_cache: bool,
    };

    pub fn init(
        target: *SignatureCache,
        gpa: std.mem.Allocator,
        capacity: u16,
        rate_limit_per_sec: u32,
    ) !void {
        assert(capacity > 0);
        const table_len: u32 = std.math.ceilPowerOfTwoAssert(u32, capacity);
        assert(std.math.isPowerOfTwo(table_len));
        assert(table_len >= capacity);
        const entries = try gpa.alloc(SignatureCacheEntry, table_len);
        for (entries) |*entry| {
            entry.active = false;
            entry.is_v1 = false;
            entry.hash = 0;
            entry.lru_tick = 0;
        }
        target.* = .{
            .entries = entries,
            .table_mask = table_len - 1,
            .probe_limit = @min(signature_cache_probe_max, table_len),
            .count = 0,
            .hash_seed = 0,
            .lru_clock = 0,
            .rate_limit_per_sec = rate_limit_per_sec,
            .window_sec = 0,
            .window_count = 0,
            .hits_count = 0,
            .misses_count = 0,
            .rate_limited_count = 0,
        };
        assert(target.entries.len == table_len);
        assert(target.probe_limit > 0);
    }

    /// Looks up a cached author or recovers it via ECDSA without inserting yet (DIV-017).
    /// Callers must call `insert` only after the chunk passes authorization checks.
    pub fn verify_or_lookup(
        self: *SignatureCache,
        signed_over: *const packet.SignedOverData,
        now_unix_ts_ms: u64,
        bypass_rate_limit: bool,
    ) SigVerifyError!VerifyResult {
        assert(self.entries.len > 0);
        if (self.lookup(signed_over)) |cached| {
            self.hits_count += 1;
            return .{ .author = cached, .from_cache = true };
        }

        if (!bypass_rate_limit and !self.consume_token(now_unix_ts_ms)) {
            self.rate_limited_count += 1;
            return error.RateLimited;
        }

        const sig = crypto.Signature.from_bytes(signed_over.signature_slice()) catch {
            return error.InvalidSignature;
        };
        const author = sig.recover(.raptorcast_chunk, signed_over.signed_message_slice()) catch {
            return error.RecoveryFailed;
        };
        self.misses_count += 1;
        assert(author.compressed[0] == 0x02 or author.compressed[0] == 0x03);
        return .{ .author = author, .from_cache = false };
    }

    fn lookup(self: *SignatureCache, key: *const packet.SignedOverData) ?crypto.PublicKey {
        assert(self.entries.len > 0);
        assert(self.probe_limit > 0);
        const h = hash_signed_over(self.hash_seed, key);
        const start: u32 = @as(u32, @truncate(h)) & self.table_mask;
        var step: u32 = 0;
        while (step < self.probe_limit) : (step += 1) {
            const idx: u32 = (start + step) & self.table_mask;
            const entry = &self.entries[idx];
            if (!entry.active) return null;
            if (entry.hash == h and entry.key.eql(key)) {
                self.lru_clock += 1;
                entry.lru_tick = self.lru_clock;
                return entry.author;
            }
        }
        return null;
    }

    pub fn insert(
        self: *SignatureCache,
        key: *const packet.SignedOverData,
        author: *const crypto.PublicKey,
        is_v1: bool,
    ) void {
        assert(self.entries.len > 0);
        assert(self.probe_limit > 0);
        const h = hash_signed_over(self.hash_seed, key);
        const start: u32 = @as(u32, @truncate(h)) & self.table_mask;
        var victim: ?*SignatureCacheEntry = null;
        var step: u32 = 0;
        while (step < self.probe_limit) : (step += 1) {
            const idx: u32 = (start + step) & self.table_mask;
            const entry = &self.entries[idx];
            if (!entry.active or (entry.hash == h and entry.key.eql(key))) {
                victim = entry;
                break;
            }
            if (!is_v1 and entry.is_v1) continue;
            if (is_better_eviction_victim(victim, entry)) {
                victim = entry;
            }
        }
        const target = victim orelse return;
        const was_active = target.active;
        self.lru_clock += 1;
        target.* = .{
            .active = true,
            .is_v1 = is_v1,
            .hash = h,
            .key = key.*,
            .author = author.*,
            .lru_tick = self.lru_clock,
        };
        if (!was_active) {
            self.count += 1;
        }
        assert(target.active);
        assert(self.count <= self.entries.len);
    }

    fn consume_token(self: *SignatureCache, now_unix_ts_ms: u64) bool {
        if (self.rate_limit_per_sec == 0) return true;
        const sec: u64 = now_unix_ts_ms / 1000;
        if (sec != self.window_sec) {
            self.window_sec = sec;
            self.window_count = 0;
        }
        assert(self.window_sec == sec);
        if (self.window_count >= self.rate_limit_per_sec) return false;
        self.window_count += 1;
        assert(self.window_count <= self.rate_limit_per_sec);
        return true;
    }
};

pub const EpochValidators = struct {
    epoch: u64,
    validators: []const assigner.ValidatorStake,

    pub fn is_member(self: *const EpochValidators, node: *const crypto.PublicKey) bool {
        assert(self.validators.len <= assigner.validator_set_size_max);
        for (self.validators) |v| {
            if (v.node.eql(node)) return true;
        }
        assert(node.compressed[0] == 0x02 or node.compressed[0] == 0x03);
        return false;
    }
};

pub const SecondaryGroup = struct {
    publisher: crypto.PublicKey,
    round_start: u64,
    round_end: u64,
    members: []const crypto.PublicKey,

    pub fn is_member(self: *const SecondaryGroup, node: *const crypto.PublicKey) bool {
        assert(self.round_start <= self.round_end);
        for (self.members) |m| {
            if (m.eql(node)) return true;
        }
        assert(node.compressed[0] == 0x02 or node.compressed[0] == 0x03);
        return false;
    }
};

pub const ProposerChecker = struct {
    context: *const anyopaque,
    check_epoch_fn: *const fn (ctx: *const anyopaque, epoch: u64, round: u64) bool,
    check_proposer_fn: *const fn (
        ctx: *const anyopaque,
        author: *const crypto.PublicKey,
        round: u64,
    ) bool,

    pub fn check_epoch(self: ProposerChecker, epoch: u64, round: u64) bool {
        assert(@intFromPtr(self.context) != 0);
        assert(@intFromPtr(self.check_epoch_fn) != 0);
        return self.check_epoch_fn(self.context, epoch, round);
    }

    pub fn check_proposer(
        self: ProposerChecker,
        author: *const crypto.PublicKey,
        round: u64,
    ) bool {
        assert(@intFromPtr(self.context) != 0);
        assert(@intFromPtr(self.check_proposer_fn) != 0);
        assert(author.compressed[0] == 0x02 or author.compressed[0] == 0x03);
        return self.check_proposer_fn(self.context, author, round);
    }

    pub fn allow_all() ProposerChecker {
        const sentinel: u8 = 0;
        const checker = ProposerChecker{
            .context = &sentinel,
            .check_epoch_fn = allow_all_epoch,
            .check_proposer_fn = allow_all_proposer,
        };
        assert(@intFromPtr(checker.check_epoch_fn) != 0);
        assert(@intFromPtr(checker.check_proposer_fn) != 0);
        return checker;
    }
};

fn allow_all_epoch(ctx: *const anyopaque, epoch: u64, round: u64) bool {
    _ = epoch;
    _ = round;
    const sentinel: *const u8 = @ptrCast(ctx);
    assert(@intFromPtr(ctx) != 0);
    assert(sentinel.* == 0);
    return true;
}

fn allow_all_proposer(ctx: *const anyopaque, author: *const crypto.PublicKey, round: u64) bool {
    _ = round;
    const sentinel: *const u8 = @ptrCast(ctx);
    assert(sentinel.* == 0);
    assert(author.compressed[0] == 0x02 or author.compressed[0] == 0x03);
    return true;
}

pub const HandleEnv = struct {
    now_unix_ts_ms: u64,
    sender: ?crypto.PublicKey,
    epoch_validators: []const EpochValidators,
    secondary_groups: []const SecondaryGroup,
    proposer_checker: ProposerChecker,
};

pub const RebroadcastAction = struct {
    author: crypto.PublicKey,
    targets: []const crypto.PublicKey,
};

pub const PacketOutcome = struct {
    status: Status,
    decoded: ?decoding.DecodedMessage,
    rebroadcast: ?RebroadcastAction,

    pub const Status = enum(u8) {
        dropped_malformed,
        dropped_invalid,
        dropped_rate_limited,
        dropped_loopback,
        dropped_invalid_sender,
        dropped_unauthorized,
        dropped_equivocation,
        dropped_tainted,
        dropped_cache_rejected,
        pending,
        recently_decoded,
        decoded,
    };
};

pub const RebroadcastSink = struct {
    context: *anyopaque,
    emit_fn: *const fn (
        ctx: *anyopaque,
        targets: []const crypto.PublicKey,
        payload: []const u8,
        stride: u16,
    ) void,
};

pub const DecodedSink = struct {
    context: *anyopaque,
    deliver_fn: *const fn (
        ctx: *anyopaque,
        author: *const crypto.PublicKey,
        app_message: []const u8,
    ) void,
};

/// Bounded zero-allocation batcher coalescing contiguous same-author rebroadcast chunks.
pub const BroadcastBatcher = struct {
    datagram: []const u8,
    stride: u16,
    sink: RebroadcastSink,
    active: bool,
    author: crypto.PublicKey,
    targets_buf: [assigner.group_nodes_max]crypto.PublicKey,
    target_count: u16,
    start_offset: u32,
    end_offset: u32,

    pub fn init(datagram: []const u8, stride: u16, sink: RebroadcastSink) BroadcastBatcher {
        assert(stride > 0);
        assert(datagram.len <= std.math.maxInt(u32));
        return .{
            .datagram = datagram,
            .stride = stride,
            .sink = sink,
            .active = false,
            .author = undefined,
            .targets_buf = undefined,
            .target_count = 0,
            .start_offset = 0,
            .end_offset = 0,
        };
    }

    pub fn queue(
        self: *BroadcastBatcher,
        start_offset: u32,
        end_offset: u32,
        author: *const crypto.PublicKey,
        targets: []const crypto.PublicKey,
    ) void {
        assert(start_offset < end_offset);
        assert(end_offset <= self.datagram.len);
        assert(targets.len <= assigner.group_nodes_max);

        if (self.active and self.author.eql(author) and self.end_offset == start_offset and
            same_targets(self.targets_buf[0..self.target_count], targets))
        {
            self.end_offset = end_offset;
            return;
        }
        self.flush();
        if (targets.len == 0) return;

        @memcpy(self.targets_buf[0..targets.len], targets);
        self.active = true;
        self.author = author.*;
        self.target_count = @intCast(targets.len);
        self.start_offset = start_offset;
        self.end_offset = end_offset;
    }

    pub fn flush(self: *BroadcastBatcher) void {
        assert(self.end_offset <= self.datagram.len);
        if (!self.active) return;
        assert(self.start_offset < self.end_offset);
        self.sink.emit_fn(
            self.sink.context,
            self.targets_buf[0..self.target_count],
            self.datagram[self.start_offset..self.end_offset],
            self.stride,
        );
        self.active = false;
        self.target_count = 0;
    }
};

fn same_targets(a: []const crypto.PublicKey, b: []const crypto.PublicKey) bool {
    assert(a.len <= assigner.group_nodes_max);
    assert(b.len <= assigner.group_nodes_max);
    if (a.len != b.len) return false;
    var i: usize = 0;
    while (i < a.len) : (i += 1) {
        if (!a[i].eql(&b[i])) return false;
    }
    return true;
}

pub const UdpStateConfig = struct {
    self_id: crypto.PublicKey,
    max_age_ms: u64,
    sig_cache_cap: u16,
    sig_rate_limit_per_sec: u32,
    round_info: round_info.RoundInfoCacheConfig,
    decoder_cache: decoding.DecoderCacheConfig,
    verify_scratch: packet.ScratchOptions,
    decoded_buf_bytes: u32,
};

/// Pure static-memory UDP ingestion, equivocation, decode, Merkle re-verify, and rebroadcast state.
pub const UdpState = struct {
    self_id: crypto.PublicKey,
    self_id_hash: crypto.NodeIdHash,
    max_age_ms: u64,
    signature_cache: SignatureCache,
    round_info_cache: round_info.RoundInfoCache,
    decoder_cache: decoding.DecoderCache,
    verify_scratch: packet.BuildScratch,
    merkle_cache: *merkle.VerifiedMerkleCache,
    decoded_buf: []u8,
    rebroadcast_buf: [assigner.group_nodes_max]crypto.PublicKey,
    primary_chunks_accepted: u64,
    secondary_chunks_accepted: u64,
    tainted_decodes_count: u64,
    equivocations_rejected: u64,

    pub fn init(
        target: *UdpState,
        gpa: std.mem.Allocator,
        config: UdpStateConfig,
    ) !void {
        assert(config.decoded_buf_bytes > 0);
        assert(config.decoder_cache.udp_message_max_age_ms == config.max_age_ms);

        var sig_cache: SignatureCache = undefined;
        try sig_cache.init(gpa, config.sig_cache_cap, config.sig_rate_limit_per_sec);
        sig_cache.hash_seed = derive_signature_cache_seed(&config.self_id);
        var ri_cache: round_info.RoundInfoCache = undefined;
        try ri_cache.init(gpa, config.round_info);
        var dec_cache: decoding.DecoderCache = undefined;
        try dec_cache.init(gpa, config.decoder_cache);
        var verify_scratch: packet.BuildScratch = undefined;
        try verify_scratch.init(gpa, config.verify_scratch);
        const merkle_cache = try gpa.create(merkle.VerifiedMerkleCache);
        merkle_cache.* = .{};
        const decoded_buf = try gpa.alloc(u8, config.decoded_buf_bytes);

        target.* = .{
            .self_id = config.self_id,
            .self_id_hash = config.self_id.node_id_hash(),
            .max_age_ms = config.max_age_ms,
            .signature_cache = sig_cache,
            .round_info_cache = ri_cache,
            .decoder_cache = dec_cache,
            .verify_scratch = verify_scratch,
            .merkle_cache = merkle_cache,
            .decoded_buf = decoded_buf,
            .rebroadcast_buf = undefined,
            .primary_chunks_accepted = 0,
            .secondary_chunks_accepted = 0,
            .tainted_decodes_count = 0,
            .equivocations_rejected = 0,
        };
    }

    pub fn set_signature_cache_seed(self: *UdpState, seed: u64) void {
        assert(self.signature_cache.count == 0);
        assert(self.signature_cache.lru_clock == 0);
        self.signature_cache.hash_seed = seed;
        assert(self.signature_cache.hash_seed == seed);
    }

    pub fn update_current_round(self: *UdpState, round: u64) round_info.UpdateRoundError!void {
        assert(self.decoded_buf.len > 0);
        try self.round_info_cache.update_current_round(round);
        assert(self.round_info_cache.current_round == round);
    }

    pub fn handle_packet(
        self: *UdpState,
        raw_packet: []const u8,
        env: *const HandleEnv,
    ) PacketOutcome {
        assert(self.decoded_buf.len > 0);
        const parsed = packet.parse_packet(raw_packet) catch return dropped(.dropped_malformed);
        const meta = packet.validate_packet_meta_cached(
            &parsed,
            env.now_unix_ts_ms,
            self.max_age_ms,
            self.merkle_cache,
        ) catch return dropped(.dropped_invalid);

        const bypass = should_bypass_rate_limit(&meta, env);
        const verified = self.signature_cache.verify_or_lookup(
            &meta.signed_over,
            env.now_unix_ts_ms,
            bypass,
        ) catch |err| {
            const st: PacketOutcome.Status = if (err == error.RateLimited)
                .dropped_rate_limited
            else
                .dropped_invalid;
            return dropped(st);
        };

        if (verified.author.eql(&self.self_id)) return dropped(.dropped_loopback);
        const chunk = packet.ValidatedChunk.from_meta(&meta, &verified.author);
        assert(!chunk.author.eql(&self.self_id));

        return switch (chunk.broadcast_mode) {
            .unspecified => self.handle_unicast(&chunk, env, verified.from_cache),
            .primary => self.handle_primary(&chunk, env, verified.from_cache),
            .secondary => self.handle_secondary(&chunk, env, verified.from_cache),
        };
    }

    pub fn handle_datagram_batch(
        self: *UdpState,
        datagram: []const u8,
        stride: u16,
        env: *const HandleEnv,
        rebroadcast_sink: RebroadcastSink,
        decoded_sink: DecodedSink,
    ) u32 {
        assert(stride > 0);
        assert(datagram.len <= std.math.maxInt(u32));

        var batcher = BroadcastBatcher.init(datagram, stride, rebroadcast_sink);
        var decoded_count: u32 = 0;
        var offset: u32 = 0;
        const limit: u32 = @intCast(datagram.len);

        while (offset < limit) {
            const end: u32 = @min(offset + @as(u32, stride), limit);
            const outcome = self.handle_packet(datagram[offset..end], env);
            if (outcome.rebroadcast) |rb| {
                batcher.queue(offset, end, &rb.author, rb.targets);
            } else {
                batcher.flush();
            }
            if (outcome.decoded) |dec| {
                decoded_sink.deliver_fn(decoded_sink.context, &dec.author, dec.app_message);
                decoded_count += 1;
            }
            offset = end;
        }
        batcher.flush();
        assert(offset == limit);
        return decoded_count;
    }

    fn handle_unicast(
        self: *UdpState,
        chunk: *const packet.ValidatedChunk,
        env: *const HandleEnv,
        sig_from_cache: bool,
    ) PacketOutcome {
        assert(chunk.broadcast_mode == .unspecified);
        const recip_hash = chunk.recipient_hash orelse return dropped(.dropped_invalid);
        if (!std.mem.eql(u8, &recip_hash, &self.self_id_hash)) {
            return dropped(.dropped_unauthorized);
        }
        // DIV-018: bind inner V0 author to authenticated transport sender.
        if (env.sender) |*sender| {
            if (!chunk.author.eql(sender)) {
                return dropped(.dropped_invalid_sender);
            }
        }
        if (!sig_from_cache) {
            self.signature_cache.insert(&chunk.signed_over, &chunk.author, false);
        }

        const ev = switch (chunk.group_id) {
            .primary => |epoch| find_epoch_validators(env.epoch_validators, epoch),
            .secondary => null,
        };
        const ctx = decoding.DecodingContext{
            .now_unix_ts_ms = env.now_unix_ts_ms,
            .validator_set_size = if (ev) |set| @intCast(set.validators.len) else null,
            .author_is_validator = if (ev) |set| set.is_member(&chunk.author) else false,
        };
        const status = self.decoder_cache.try_decode(chunk, ctx, self.decoded_buf) catch |err| {
            return map_decode_error(err);
        };
        return switch (status) {
            .rejected_by_cache => dropped(.dropped_cache_rejected),
            .recently_decoded => .{
                .status = .recently_decoded,
                .decoded = null,
                .rebroadcast = null,
            },
            .needs_more_symbols => .{ .status = .pending, .decoded = null, .rebroadcast = null },
            .decoded => |dec| blk: {
                if (chunk.verify_v0_app_message_hash(dec.app_message)) |ok| {
                    if (!ok) {
                        self.decoder_cache.mark_tainted(chunk);
                        self.tainted_decodes_count += 1;
                        break :blk dropped(.dropped_tainted);
                    }
                }
                assert(dec.app_message.len == chunk.app_message_len);
                break :blk .{ .status = .decoded, .decoded = dec, .rebroadcast = null };
            },
        };
    }

    fn handle_primary(
        self: *UdpState,
        chunk: *const packet.ValidatedChunk,
        env: *const HandleEnv,
        sig_from_cache: bool,
    ) PacketOutcome {
        assert(chunk.broadcast_mode == .primary);
        const epoch: u64 = switch (chunk.group_id) {
            .primary => |e| e,
            .secondary => return dropped(.dropped_invalid),
        };
        const round: u64 = switch (chunk.encoding_scheme) {
            .deterministic25 => |r| r,
            .unspecified => return dropped(.dropped_invalid),
        };
        const ev = find_epoch_validators(env.epoch_validators, epoch) orelse {
            return dropped(.dropped_unauthorized);
        };
        if (!ev.is_member(&chunk.author)) return dropped(.dropped_unauthorized);
        if (env.sender) |*sender| {
            if (!ev.is_member(sender)) return dropped(.dropped_unauthorized);
        }
        if (!env.proposer_checker.check_epoch(epoch, round)) return dropped(.dropped_unauthorized);
        if (!env.proposer_checker.check_proposer(&chunk.author, round)) {
            return dropped(.dropped_unauthorized);
        }
        if (!sig_from_cache) {
            self.signature_cache.insert(&chunk.signed_over, &chunk.author, true);
        }

        const slot = self.round_info_cache.get_or_insert_primary(round, &chunk.author) orelse {
            return dropped(.dropped_cache_rejected);
        };
        if (!slot.try_commit(chunk)) {
            self.equivocations_rejected += 1;
            return dropped(.dropped_equivocation);
        }

        const routing = slot.resolve_primary_routing(
            ev.validators,
            chunk,
            self.verify_scratch.stake_buf,
            self.verify_scratch.remaining_buf,
        ) orelse return dropped(.dropped_invalid);

        self.primary_chunks_accepted += 1;
        const rb_len: u16 = if (routing.recipient.eql(&self.self_id))
            routing.write_rebroadcast_targets(&self.rebroadcast_buf)
        else
            0;

        const ctx = decoding.DecodingContext{
            .now_unix_ts_ms = env.now_unix_ts_ms,
            .validator_set_size = @intCast(ev.validators.len),
            .author_is_validator = true,
        };
        assert(rb_len <= assigner.group_nodes_max);
        return self.finalize_primary_decode(chunk, ev, ctx, rb_len);
    }

    fn finalize_primary_decode(
        self: *UdpState,
        chunk: *const packet.ValidatedChunk,
        ev: *const EpochValidators,
        ctx: decoding.DecodingContext,
        rb_len: u16,
    ) PacketOutcome {
        assert(chunk.broadcast_mode == .primary);
        const status = self.decoder_cache.try_decode(chunk, ctx, self.decoded_buf) catch |err| {
            return map_decode_error(err);
        };
        const rb: ?RebroadcastAction = if (rb_len > 0)
            .{ .author = chunk.author, .targets = self.rebroadcast_buf[0..rb_len] }
        else
            null;
        return switch (status) {
            .rejected_by_cache => dropped(.dropped_cache_rejected),
            .recently_decoded => .{
                .status = .recently_decoded,
                .decoded = null,
                .rebroadcast = rb,
            },
            .needs_more_symbols => .{ .status = .pending, .decoded = null, .rebroadcast = rb },
            .decoded => |dec| blk: {
                const recomputed = packet.calc_global_merkle_root_primary(
                    dec.app_message,
                    ev.validators,
                    &chunk.author,
                    &self.verify_scratch,
                ) catch {
                    self.decoder_cache.mark_tainted(chunk);
                    self.tainted_decodes_count += 1;
                    break :blk dropped(.dropped_tainted);
                };
                if (!std.mem.eql(u8, &recomputed, &chunk.merkle_root)) {
                    self.decoder_cache.mark_tainted(chunk);
                    self.tainted_decodes_count += 1;
                    break :blk dropped(.dropped_tainted);
                }
                self.merkle_cache.load_tree(&self.verify_scratch.merkle_tree);
                assert(std.mem.eql(u8, &recomputed, &chunk.merkle_root));
                break :blk .{ .status = .decoded, .decoded = dec, .rebroadcast = rb };
            },
        };
    }

    fn handle_secondary(
        self: *UdpState,
        chunk: *const packet.ValidatedChunk,
        env: *const HandleEnv,
        sig_from_cache: bool,
    ) PacketOutcome {
        assert(chunk.broadcast_mode == .secondary);
        const round: u64 = switch (chunk.encoding_scheme) {
            .deterministic25 => |r| r,
            .unspecified => return dropped(.dropped_invalid),
        };
        const group = find_secondary_group(env.secondary_groups, &chunk.author, round) orelse {
            return dropped(.dropped_unauthorized);
        };
        if (env.sender) |*sender| {
            if (!sender.eql(&group.publisher) and !group.is_member(sender)) {
                return dropped(.dropped_unauthorized);
            }
        }
        if (!sig_from_cache) {
            self.signature_cache.insert(&chunk.signed_over, &chunk.author, true);
        }

        const slot = self.round_info_cache.get_or_insert_secondary(&chunk.author, round) orelse {
            return dropped(.dropped_cache_rejected);
        };
        if (!slot.try_commit(chunk)) {
            self.equivocations_rejected += 1;
            return dropped(.dropped_equivocation);
        }

        const routing = slot.resolve_secondary_routing(
            group.members,
            chunk,
            self.verify_scratch.assign_nodes,
        ) orelse return dropped(.dropped_invalid);

        self.secondary_chunks_accepted += 1;
        const rb_len: u16 = if (routing.recipient.eql(&self.self_id))
            routing.write_rebroadcast_targets(&self.rebroadcast_buf)
        else
            0;

        const ctx = decoding.DecodingContext{
            .now_unix_ts_ms = env.now_unix_ts_ms,
            .validator_set_size = null,
            .author_is_validator = false,
        };
        assert(rb_len <= assigner.group_nodes_max);
        return self.finalize_secondary_decode(chunk, @intCast(group.members.len), ctx, rb_len);
    }

    fn finalize_secondary_decode(
        self: *UdpState,
        chunk: *const packet.ValidatedChunk,
        group_size: u16,
        ctx: decoding.DecodingContext,
        rb_len: u16,
    ) PacketOutcome {
        assert(chunk.broadcast_mode == .secondary);
        const status = self.decoder_cache.try_decode(chunk, ctx, self.decoded_buf) catch |err| {
            return map_decode_error(err);
        };
        const rb: ?RebroadcastAction = if (rb_len > 0)
            .{ .author = chunk.author, .targets = self.rebroadcast_buf[0..rb_len] }
        else
            null;
        return switch (status) {
            .rejected_by_cache => dropped(.dropped_cache_rejected),
            .recently_decoded => .{
                .status = .recently_decoded,
                .decoded = null,
                .rebroadcast = rb,
            },
            .needs_more_symbols => .{ .status = .pending, .decoded = null, .rebroadcast = rb },
            .decoded => |dec| blk: {
                const recomputed = packet.calc_global_merkle_root_secondary(
                    dec.app_message,
                    group_size,
                    &self.verify_scratch,
                ) catch {
                    self.decoder_cache.mark_tainted(chunk);
                    self.tainted_decodes_count += 1;
                    break :blk dropped(.dropped_tainted);
                };
                if (!std.mem.eql(u8, &recomputed, &chunk.merkle_root)) {
                    self.decoder_cache.mark_tainted(chunk);
                    self.tainted_decodes_count += 1;
                    break :blk dropped(.dropped_tainted);
                }
                self.merkle_cache.load_tree(&self.verify_scratch.merkle_tree);
                assert(std.mem.eql(u8, &recomputed, &chunk.merkle_root));
                break :blk .{ .status = .decoded, .decoded = dec, .rebroadcast = rb };
            },
        };
    }
};

fn dropped(status: PacketOutcome.Status) PacketOutcome {
    assert(status != .decoded and status != .pending);
    assert(status != .recently_decoded);
    return .{ .status = status, .decoded = null, .rebroadcast = null };
}

fn map_decode_error(err: decoding.TryDecodeError) PacketOutcome {
    const status: PacketOutcome.Status = switch (err) {
        error.MessageTainted => .dropped_tainted,
        else => .dropped_invalid,
    };
    assert(status == .dropped_tainted or status == .dropped_invalid);
    assert(err != error.MessageTainted or status == .dropped_tainted);
    return dropped(status);
}

fn is_better_eviction_victim(
    current: ?*const SignatureCacheEntry,
    candidate: *const SignatureCacheEntry,
) bool {
    assert(candidate.active);
    const cur = current orelse return true;
    assert(cur.active);
    if (cur.is_v1 != candidate.is_v1) {
        return !candidate.is_v1;
    }
    return candidate.lru_tick < cur.lru_tick;
}

fn derive_signature_cache_seed(self_id: *const crypto.PublicKey) u64 {
    assert(self_id.compressed[0] == 0x02 or self_id.compressed[0] == 0x03);
    var hasher = std.crypto.hash.Blake3.init(.{ .key = null });
    hasher.update(&self_id.compressed);
    hasher.update("zinx-sigcache-v1");
    var digest: [std.crypto.hash.Blake3.digest_length]u8 = undefined;
    hasher.final(&digest);
    assert(digest.len == 32);
    return std.mem.readInt(u64, digest[0..8], .little);
}

fn hash_signed_over(seed: u64, key: *const packet.SignedOverData) u64 {
    assert(key.signature_slice().len == 65);
    assert(key.signed_message_slice().len > 0);
    return switch (key.*) {
        .v0 => |*buf| std.hash.Wyhash.hash(seed, buf),
        .v1 => |*buf| std.hash.Wyhash.hash(seed ^ 1, buf),
    };
}

fn should_bypass_rate_limit(meta: *const packet.ValidatedMeta, env: *const HandleEnv) bool {
    const sender = env.sender orelse return false;
    assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
    switch (meta.group_id) {
        .primary => |epoch| {
            const ev = find_epoch_validators(env.epoch_validators, epoch) orelse return false;
            assert(ev.epoch == epoch);
            return ev.is_member(&sender);
        },
        .secondary => |round| {
            if (meta.broadcast_mode != .secondary) return false;
            if (is_secondary_group_publisher(env.secondary_groups, &sender, round)) {
                return true;
            }
            return is_any_epoch_validator(env.epoch_validators, &sender);
        },
    }
}

fn is_secondary_group_publisher(
    groups: []const SecondaryGroup,
    sender: *const crypto.PublicKey,
    round: u64,
) bool {
    assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
    assert(groups.len <= std.math.maxInt(u32));
    for (groups) |*g| {
        if (round < g.round_start or round >= g.round_end) continue;
        if (g.publisher.eql(sender)) return true;
    }
    return false;
}

fn is_any_epoch_validator(
    sets: []const EpochValidators,
    sender: *const crypto.PublicKey,
) bool {
    assert(sender.compressed[0] == 0x02 or sender.compressed[0] == 0x03);
    assert(sets.len <= std.math.maxInt(u32));
    for (sets) |*ev| {
        if (ev.is_member(sender)) return true;
    }
    return false;
}

fn find_epoch_validators(
    sets: []const EpochValidators,
    epoch: u64,
) ?*const EpochValidators {
    for (sets) |*ev| {
        if (ev.epoch == epoch) {
            assert(ev.epoch == epoch);
            return ev;
        }
    }
    assert(sets.len <= std.math.maxInt(u32));
    return null;
}

fn find_secondary_group(
    groups: []const SecondaryGroup,
    publisher: *const crypto.PublicKey,
    round: u64,
) ?*const SecondaryGroup {
    for (groups) |*g| {
        if (g.publisher.eql(publisher) and round >= g.round_start and round < g.round_end) {
            assert(round >= g.round_start);
            assert(round < g.round_end);
            return g;
        }
    }
    assert(groups.len <= std.math.maxInt(u32));
    return null;
}

fn make_test_kp(seed: u8) crypto.KeyPair {
    assert(seed != 0);
    var secret = [_]u8{0} ** 32;
    secret[31] = seed;
    const kp = crypto.KeyPair.from_secret_bytes(&secret) catch unreachable;
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    return kp;
}

fn make_test_udp_config(self_pk: crypto.PublicKey, rate_limit: u32) UdpStateConfig {
    assert(self_pk.compressed[0] == 0x02 or self_pk.compressed[0] == 0x03);
    const tier = decoding.TierPoolConfig{
        .slot_cap = 4,
        .min_slots_per_author = 2,
        .max_bytes_per_author = 512 * 1024,
        .max_total_bytes = 2 * 1024 * 1024,
        .slot_arena_bytes = 256 * 1024,
        .staging_symbols_cap = 16,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
    assert(tier.slot_cap == 4);
    return .{
        .self_id = self_pk,
        .max_age_ms = 10_000,
        .sig_cache_cap = 64,
        .sig_rate_limit_per_sec = rate_limit,
        .round_info = .{
            .primary_slots_cap = 16,
            .secondary_slots_cap = 16,
            .author_quota_cap = 16,
            .assignment_nodes_cap = 8,
            .assignment_chunks_cap = 128,
        },
        .decoder_cache = .{
            .udp_message_max_age_ms = 10_000,
            .recently_decoded_cap = 16,
            .recently_decoded_seen_esis_cap = 128,
            .broadcast_tier = tier,
            .validator_tier = tier,
            .p2p_tier = tier,
        },
        .verify_scratch = .{
            .packet_cap = 1,
            .segment_len_max = packet.v1_default_segment_len,
            .raptor_arena_bytes = 256 * 1024,
            .merkle_depth_cap = 10,
            .group_nodes_cap = 8,
        },
        .decoded_buf_bytes = 32 * 1024,
    };
}

test {
    _ = @import("assigner.zig");
    _ = @import("packet.zig");
    _ = @import("message.zig");
    _ = @import("round_info.zig");
    _ = @import("decoding.zig");
}

test "end-to-end V1 primary encode, parse, rebroadcast batcher, decode, and Merkle re-verify" {
    const backing = try std.testing.allocator.alloc(u8, 12 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const proposer = make_test_kp(40);
    const val_a = make_test_kp(41);
    const val_b = make_test_kp(42);
    const val_c = make_test_kp(43);

    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), make_test_udp_config(val_a.public_key, 1000));
    var state_b: UdpState = undefined;
    try state_b.init(sa.allocator(), make_test_udp_config(val_b.public_key, 1000));
    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 64,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    // Seal StaticAllocator BEFORE any runtime packet build, parse, rebroadcast, or decode!
    sa.seal();

    const validators = [_]assigner.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 300 },
        .{ .node = val_b.public_key, .stake = 300 },
        .{ .node = val_c.public_key, .stake = 300 },
    };
    const ev = [_]EpochValidators{.{ .epoch = 5, .validators = &validators }};
    const env = HandleEnv{
        .now_unix_ts_ms = 2_000_000_000_500,
        .sender = proposer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };

    // Wrap payload inside outer RLP router envelope.
    var payload_raw: [3200]u8 = undefined;
    for (&payload_raw, 0..) |*b, idx| b.* = @truncate(idx * 5 + 3);
    var router_buf: [4096]u8 = undefined;
    const router_msg = try message.encode_router_bytes_payload(.app, &payload_raw, &router_buf);

    const builder = packet.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 2_000_000_000_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const pkt_count = try builder.build_v1_primary(5, 77, &validators, router_msg, &scratch);
    try std.testing.expectEqual(@as(u32, 9), pkt_count);

    // Deliver all first-hop packets to their assigned validator, and forward rebroadcasts to val_b.
    var val_b_decoded: [4096]u8 = undefined;
    var val_b_decoded_len: usize = 0;
    var rebroadcasts_from_a: u32 = 0;

    for (scratch.packets[0..pkt_count]) |pkt| {
        if (pkt.recipient.eql(&val_a.public_key)) {
            const out_a = state_a.handle_packet(pkt.data, &env);
            try std.testing.expect(out_a.rebroadcast != null);
            rebroadcasts_from_a += 1;
            const out_b = state_b.handle_packet(pkt.data, &env);
            if (out_b.decoded) |dec| {
                @memcpy(val_b_decoded[0..dec.app_message.len], dec.app_message);
                val_b_decoded_len = dec.app_message.len;
            }
        } else {
            const out_b = state_b.handle_packet(pkt.data, &env);
            if (out_b.decoded) |dec| {
                @memcpy(val_b_decoded[0..dec.app_message.len], dec.app_message);
                val_b_decoded_len = dec.app_message.len;
            }
        }
    }
    try std.testing.expect(rebroadcasts_from_a > 0);
    try std.testing.expectEqual(router_msg.len, val_b_decoded_len);
    const unwrapped = try message.decode_router_message(
        val_b_decoded[0..val_b_decoded_len],
        .{ .allow_zstd = false },
    );
    try std.testing.expectEqual(message.MessageType.app, unwrapped.message_type);
    try std.testing.expect(state_a.signature_cache.hits_count > 0);

    // DIV-008 through UdpState.
    try state_a.update_current_round(77);
    try std.testing.expectError(error.RoundRepeated, state_a.update_current_round(77));
    try std.testing.expectError(error.RoundRegressed, state_a.update_current_round(76));
}

test "equivocation rejection, V0 unicast loopback/spoof, and corrupted V1 decode tainting" {
    const backing = try std.testing.allocator.alloc(u8, 12 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const proposer = make_test_kp(50);
    const val_a = make_test_kp(51);
    const val_b = make_test_kp(52);

    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), make_test_udp_config(val_a.public_key, 1000));
    var state_prop: UdpState = undefined;
    try state_prop.init(sa.allocator(), make_test_udp_config(proposer.public_key, 1000));
    var scratch_a: packet.BuildScratch = undefined;
    try scratch_a.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    var scratch_b: packet.BuildScratch = undefined;
    try scratch_b.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const validators = [_]assigner.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 200 },
        .{ .node = val_b.public_key, .stake = 200 },
    };
    const ev = [_]EpochValidators{.{ .epoch = 1, .validators = &validators }};
    const env = HandleEnv{
        .now_unix_ts_ms = 500_500,
        .sender = proposer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const builder = packet.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 500_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };

    // 1. Equivocation: two different messages for round 10 -> second is rejected.
    const msg1 = [_]u8{0x11} ** 2400;
    const msg2 = [_]u8{0x22} ** 2400;
    const n1 = try builder.build_v1_primary(1, 10, &validators, &msg1, &scratch_a);
    const n2 = try builder.build_v1_primary(1, 10, &validators, &msg2, &scratch_b);
    try std.testing.expect(n1 > 0 and n2 > 0);
    const ok1 = state_a.handle_packet(scratch_a.packets[0].data, &env);
    try std.testing.expectEqual(PacketOutcome.Status.pending, ok1.status);
    const eq = state_a.handle_packet(scratch_b.packets[0].data, &env);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_equivocation, eq.status);
    try std.testing.expect(eq.rebroadcast == null);

    // 2. Loopback rejection on proposer's own UdpState.
    const lb = state_prop.handle_packet(scratch_a.packets[0].data, &env);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_loopback, lb.status);

    // 3. Corrupted decode tainting: build valid V1 packets for round 11, then corrupt
    //    the last chunk's payload BEFORE rebuilding Merkle tree & re-signing header.
    const n3 = try builder.build_v1_primary(1, 11, &validators, &msg1, &scratch_a);
    try std.testing.expect(n3 >= 6);
    const depth = scratch_a.packets[0].data[67] & 0x0f;
    const proof_bytes: usize = @as(usize, depth - 1) * 20;
    const chunk_hdr_start: usize = packet.v1_header_bytes + proof_bytes;
    const seg_len: usize = packet.v1_default_segment_len;

    // Tamper the last chunk's symbol payload so earlier chunks still decode `msg1`,
    // while the signed global Merkle root commits to the tampered final leaf!
    const last_off = (n3 - 1) * seg_len;
    scratch_a.packet_bytes[last_off + chunk_hdr_start + 4] ^= 0xff;
    var cid: u32 = 0;
    while (cid < n3) : (cid += 1) {
        const pkt_slice = scratch_a.packet_bytes[cid * seg_len .. (cid + 1) * seg_len];
        scratch_a.leaf_hashes[cid] = merkle.hash_leaf(pkt_slice[chunk_hdr_start..seg_len]);
    }
    scratch_a.merkle_tree.build(scratch_a.leaf_hashes[0..n3], depth);
    const forged_root = scratch_a.merkle_tree.root();
    var forged_hdr: [packet.v1_header_bytes]u8 = undefined;
    @memcpy(&forged_hdr, scratch_a.packets[0].data[0..packet.v1_header_bytes]);
    @memcpy(forged_hdr[93..113], &forged_root);
    const forged_sig = proposer.sign(.raptorcast_chunk, forged_hdr[65..]).to_bytes();
    @memcpy(forged_hdr[0..65], &forged_sig);

    var sibs: [merkle.siblings_max]merkle.Hash20 = undefined;
    cid = 0;
    while (cid < n3) : (cid += 1) {
        const pkt_mut = scratch_a.packet_bytes[cid * seg_len .. (cid + 1) * seg_len];
        @memcpy(pkt_mut[0..packet.v1_header_bytes], &forged_hdr);
        const sc = scratch_a.merkle_tree.proof(@intCast(cid), &sibs);
        var s_i: usize = 0;
        while (s_i < sc) : (s_i += 1) {
            @memcpy(pkt_mut[packet.v1_header_bytes + s_i * 20 ..][0..20], &sibs[s_i]);
        }
    }

    var tainted_triggered = false;
    var post_taint_rejected = false;
    cid = 0;
    while (cid < n3 - 1) : (cid += 1) {
        const out = state_a.handle_packet(scratch_a.packets[cid].data, &env);
        try std.testing.expect(out.decoded == null);
        if (out.status == .dropped_tainted) {
            try std.testing.expect(out.rebroadcast == null);
            if (!tainted_triggered) {
                tainted_triggered = true;
            } else {
                post_taint_rejected = true;
            }
        }
    }
    try std.testing.expect(tainted_triggered);
    try std.testing.expect(post_taint_rejected);
    try std.testing.expectEqual(@as(u64, 1), state_a.tainted_decodes_count);
}

test "V1 secondary, V0 unicast spoof rejection, BroadcastBatcher, and sig rate limit" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const publisher = make_test_kp(60);
    const fn_a = make_test_kp(61);
    const fn_b = make_test_kp(62);
    const outsider = make_test_kp(63);

    // Rate limit = 1/sec to verify rate-limiting and cache hits.
    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), make_test_udp_config(fn_a.public_key, 1));
    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const members = [_]crypto.PublicKey{ fn_a.public_key, fn_b.public_key };
    const sec_groups = [_]SecondaryGroup{.{
        .publisher = publisher.public_key,
        .round_start = 10,
        .round_end = 20,
        .members = &members,
    }};
    const env_sec = HandleEnv{
        .now_unix_ts_ms = 900_500,
        .sender = publisher.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &sec_groups,
        .proposer_checker = ProposerChecker.allow_all(),
    };

    const builder = packet.MessageBuilder{
        .keypair = &publisher,
        .unix_ts_ms = 900_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const msg_sec = [_]u8{0x5a} ** 2000;
    const sec_n = try builder.build_v1_secondary(2, 15, &members, &msg_sec, &scratch);
    try std.testing.expect(sec_n >= 4);

    // Pack all packets for fn_a contiguously into a datagram and process via handle_datagram_batch.
    const BatchCtx = struct {
        rb_batches: u32 = 0,
        rb_bytes: u32 = 0,
        decoded_len: u32 = 0,
        decoded_buf: [4096]u8 = undefined,
        fn on_rb(
            ctx: *anyopaque,
            targets: []const crypto.PublicKey,
            data: []const u8,
            stride: u16,
        ) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            assert(targets.len == 1);
            assert(stride == packet.v1_default_segment_len);
            self.rb_batches += 1;
            self.rb_bytes += @intCast(data.len);
        }
        fn on_dec(ctx: *anyopaque, author: *const crypto.PublicKey, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            assert(author.compressed[0] == 0x02 or author.compressed[0] == 0x03);
            assert(data.len <= self.decoded_buf.len);
            @memcpy(self.decoded_buf[0..data.len], data);
            self.decoded_len = @intCast(data.len);
        }
    };
    var datagram: [32 * packet.v1_default_segment_len]u8 = undefined;
    var dg_len: usize = 0;
    for (scratch.packets[0..sec_n]) |pkt| {
        if (pkt.recipient.eql(&fn_a.public_key)) {
            @memcpy(datagram[dg_len .. dg_len + pkt.data.len], pkt.data);
            dg_len += pkt.data.len;
        }
    }
    for (scratch.packets[0..sec_n]) |pkt| {
        if (!pkt.recipient.eql(&fn_a.public_key)) {
            @memcpy(datagram[dg_len .. dg_len + pkt.data.len], pkt.data);
            dg_len += pkt.data.len;
        }
    }

    var bctx: BatchCtx = .{};
    const dec_cnt = state_a.handle_datagram_batch(
        datagram[0..dg_len],
        packet.v1_default_segment_len,
        &env_sec,
        .{ .context = &bctx, .emit_fn = BatchCtx.on_rb },
        .{ .context = &bctx, .deliver_fn = BatchCtx.on_dec },
    );
    try std.testing.expectEqual(@as(u32, 1), dec_cnt);
    try std.testing.expectEqual(@as(u32, 1), bctx.rb_batches);
    try std.testing.expectEqualSlices(u8, &msg_sec, bctx.decoded_buf[0..bctx.decoded_len]);

    const v0_builder = packet.MessageBuilder{
        .keypair = &outsider,
        .unix_ts_ms = 900_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(1),
    };
    const u_cnt = try v0_builder.build_v0_unicast(
        .{ .primary = 1 },
        &fn_b.public_key,
        "spoofed unicast 1",
        &scratch,
    );
    try std.testing.expect(u_cnt >= 1);
    const first_v0 = state_a.handle_packet(scratch.packets[0].data, &env_sec);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_unauthorized, first_v0.status);

    const u_cnt2 = try v0_builder.build_v0_unicast(
        .{ .primary = 1 },
        &fn_b.public_key,
        "spoofed unicast 2",
        &scratch,
    );
    try std.testing.expect(u_cnt2 >= 1);
    const rl_out = state_a.handle_packet(scratch.packets[0].data, &env_sec);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_rate_limited, rl_out.status);

    var env_next = env_sec;
    env_next.now_unix_ts_ms = 901_500;
    const spoof_out = state_a.handle_packet(scratch.packets[0].data, &env_next);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_unauthorized, spoof_out.status);
}

test "DIV-017: Secondary V1 publisher bypasses exhausted global signature rate limit" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const publisher = make_test_kp(70);
    const fn_a = make_test_kp(71);
    const fn_b = make_test_kp(72);
    const flooder = make_test_kp(73);

    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), make_test_udp_config(fn_a.public_key, 1));
    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const members = [_]crypto.PublicKey{ fn_a.public_key, fn_b.public_key };
    const sec_groups = [_]SecondaryGroup{.{
        .publisher = publisher.public_key,
        .round_start = 10,
        .round_end = 20,
        .members = &members,
    }};
    const env_flood = HandleEnv{
        .now_unix_ts_ms = 900_500,
        .sender = flooder.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &sec_groups,
        .proposer_checker = ProposerChecker.allow_all(),
    };

    const flood_b1 = packet.MessageBuilder{
        .keypair = &flooder,
        .unix_ts_ms = 900_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(1),
    };
    const f1_cnt = try flood_b1.build_v0_unicast(
        .{ .primary = 1 },
        &fn_b.public_key,
        "f1",
        &scratch,
    );
    try std.testing.expect(f1_cnt >= 1);
    try std.testing.expectEqual(
        PacketOutcome.Status.dropped_unauthorized,
        state_a.handle_packet(scratch.packets[0].data, &env_flood).status,
    );
    const f2_cnt = try flood_b1.build_v0_unicast(
        .{ .primary = 1 },
        &fn_b.public_key,
        "f2",
        &scratch,
    );
    try std.testing.expect(f2_cnt >= 1);
    try std.testing.expectEqual(
        PacketOutcome.Status.dropped_rate_limited,
        state_a.handle_packet(scratch.packets[0].data, &env_flood).status,
    );

    const msg_sec = [_]u8{0x7c} ** 2000;
    const unauth_sec = try flood_b1.build_v1_secondary(2, 15, &members, &msg_sec, &scratch);
    try std.testing.expect(unauth_sec >= 1);
    try std.testing.expectEqual(
        PacketOutcome.Status.dropped_rate_limited,
        state_a.handle_packet(scratch.packets[0].data, &env_flood).status,
    );

    const pub_builder = packet.MessageBuilder{
        .keypair = &publisher,
        .unix_ts_ms = 900_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const sec_n = try pub_builder.build_v1_secondary(2, 15, &members, &msg_sec, &scratch);
    try std.testing.expect(sec_n >= 4);

    const env_member = HandleEnv{
        .now_unix_ts_ms = 900_500,
        .sender = fn_b.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &sec_groups,
        .proposer_checker = ProposerChecker.allow_all(),
    };
    try std.testing.expectEqual(
        PacketOutcome.Status.dropped_rate_limited,
        state_a.handle_packet(scratch.packets[0].data, &env_member).status,
    );

    const env_pub = HandleEnv{
        .now_unix_ts_ms = 900_500,
        .sender = publisher.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &sec_groups,
        .proposer_checker = ProposerChecker.allow_all(),
    };
    var decoded_len: usize = 0;
    var decoded_copy: [4096]u8 = undefined;
    for (scratch.packets[0..sec_n]) |pkt| {
        const out = state_a.handle_packet(pkt.data, &env_pub);
        try std.testing.expect(out.status != .dropped_rate_limited);
        if (out.decoded) |dec| {
            @memcpy(decoded_copy[0..dec.app_message.len], dec.app_message);
            decoded_len = dec.app_message.len;
        }
    }
    try std.testing.expectEqual(msg_sec.len, decoded_len);
    try std.testing.expectEqualSlices(u8, &msg_sec, decoded_copy[0..decoded_len]);
    try std.testing.expect(state_a.signature_cache.hits_count > 0);
}

test "DIV-017: unauthorized spoofed chunks do not populate or evict SignatureCache" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const proposer = make_test_kp(80);
    const val_a = make_test_kp(81);
    const val_b = make_test_kp(82);
    const attacker = make_test_kp(83);

    var cfg = make_test_udp_config(val_a.public_key, 10_000);
    cfg.sig_cache_cap = 4;
    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), cfg);

    var scratch_valid: packet.BuildScratch = undefined;
    try scratch_valid.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    var scratch_spoof: packet.BuildScratch = undefined;
    try scratch_spoof.init(sa.allocator(), .{
        .packet_cap = 8,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const validators = [_]assigner.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 200 },
        .{ .node = val_b.public_key, .stake = 200 },
    };
    const ev = [_]EpochValidators{.{ .epoch = 1, .validators = &validators }};
    const env_valid = HandleEnv{
        .now_unix_ts_ms = 600_500,
        .sender = proposer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };

    const valid_builder = packet.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 600_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const valid_msg = [_]u8{0x33} ** 2400;
    const valid_cnt = try valid_builder.build_v1_primary(
        1,
        20,
        &validators,
        &valid_msg,
        &scratch_valid,
    );
    try std.testing.expect(valid_cnt >= 2);
    const first_out = state_a.handle_packet(scratch_valid.packets[0].data, &env_valid);
    try std.testing.expectEqual(PacketOutcome.Status.pending, first_out.status);
    try std.testing.expectEqual(@as(u64, 1), state_a.signature_cache.misses_count);
    try std.testing.expectEqual(@as(u64, 0), state_a.signature_cache.hits_count);

    const env_att = HandleEnv{
        .now_unix_ts_ms = 600_500,
        .sender = val_b.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    var spoof_idx: u32 = 0;
    while (spoof_idx < 32) : (spoof_idx += 1) {
        const spoof_builder = packet.MessageBuilder{
            .keypair = &attacker,
            .unix_ts_ms = 600_000 + spoof_idx,
            .v0_segment_len = 1440,
            .v0_merkle_depth = packet.v0_default_depth,
            .v0_redundancy = assigner.Redundancy.from_u8(1),
        };
        const target_pk = if (spoof_idx % 2 == 0) &val_b.public_key else &val_a.public_key;
        const cnt = try spoof_builder.build_v0_unicast(
            .{ .primary = 1 },
            target_pk,
            "spoof payload",
            &scratch_spoof,
        );
        try std.testing.expect(cnt >= 1);
        const out = state_a.handle_packet(scratch_spoof.packets[0].data, &env_att);
        const expected: PacketOutcome.Status = if (spoof_idx % 2 == 0)
            .dropped_unauthorized
        else
            .dropped_invalid_sender;
        try std.testing.expectEqual(expected, out.status);
    }

    const misses_before_replay = state_a.signature_cache.misses_count;
    const hits_before_replay = state_a.signature_cache.hits_count;
    const replay_spoof = state_a.handle_packet(scratch_spoof.packets[0].data, &env_att);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_invalid_sender, replay_spoof.status);
    try std.testing.expectEqual(hits_before_replay, state_a.signature_cache.hits_count);
    try std.testing.expectEqual(misses_before_replay + 1, state_a.signature_cache.misses_count);

    const misses_before_valid = state_a.signature_cache.misses_count;
    const second_out = state_a.handle_packet(scratch_valid.packets[1].data, &env_valid);
    try std.testing.expectEqual(PacketOutcome.Status.decoded, second_out.status);
    try std.testing.expectEqual(hits_before_replay + 1, state_a.signature_cache.hits_count);
    try std.testing.expectEqual(misses_before_valid, state_a.signature_cache.misses_count);
}

test "DIV-017: V0 unicast flood cannot evict cached V1 signature" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const proposer = make_test_kp(84);
    const val_a = make_test_kp(85);
    const val_b = make_test_kp(86);
    const attacker = make_test_kp(87);

    var cfg = make_test_udp_config(val_a.public_key, 10_000);
    cfg.sig_cache_cap = 4;
    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), cfg);

    var scratch_v1: packet.BuildScratch = undefined;
    try scratch_v1.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    var scratch_v0: packet.BuildScratch = undefined;
    try scratch_v0.init(sa.allocator(), .{
        .packet_cap = 8,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const validators = [_]assigner.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 200 },
        .{ .node = val_b.public_key, .stake = 200 },
    };
    const ev = [_]EpochValidators{.{ .epoch = 1, .validators = &validators }};
    const env_v1 = HandleEnv{
        .now_unix_ts_ms = 650_500,
        .sender = proposer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const v1_builder = packet.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 650_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const v1_msg = [_]u8{0x44} ** 2400;
    const v1_cnt = try v1_builder.build_v1_primary(1, 30, &validators, &v1_msg, &scratch_v1);
    try std.testing.expect(v1_cnt >= 2);

    const first_v1 = state_a.handle_packet(scratch_v1.packets[0].data, &env_v1);
    try std.testing.expectEqual(PacketOutcome.Status.pending, first_v1.status);
    try std.testing.expectEqual(@as(u64, 1), state_a.signature_cache.misses_count);

    const env_v0 = HandleEnv{
        .now_unix_ts_ms = 650_500,
        .sender = attacker.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    var idx: u32 = 0;
    while (idx < 32) : (idx += 1) {
        const v0_builder = packet.MessageBuilder{
            .keypair = &attacker,
            .unix_ts_ms = 650_000 + idx,
            .v0_segment_len = 1440,
            .v0_merkle_depth = packet.v0_default_depth,
            .v0_redundancy = assigner.Redundancy.from_u8(1),
        };
        const cnt = try v0_builder.build_v0_unicast(
            .{ .primary = 1 },
            &val_a.public_key,
            "legit v0 flood payload",
            &scratch_v0,
        );
        try std.testing.expect(cnt >= 1);
        const out = state_a.handle_packet(scratch_v0.packets[0].data, &env_v0);
        try std.testing.expectEqual(PacketOutcome.Status.decoded, out.status);
    }

    const misses_before = state_a.signature_cache.misses_count;
    const hits_before = state_a.signature_cache.hits_count;
    const second_v1 = state_a.handle_packet(scratch_v1.packets[1].data, &env_v1);
    try std.testing.expectEqual(PacketOutcome.Status.decoded, second_v1.status);
    try std.testing.expectEqual(hits_before + 1, state_a.signature_cache.hits_count);
    try std.testing.expectEqual(misses_before, state_a.signature_cache.misses_count);
}

test "DIV-017: validator verification does not consume tokens from public rate-limit bucket" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const proposer = make_test_kp(88);
    const val_a = make_test_kp(89);
    const val_b = make_test_kp(93);
    const public_peer = make_test_kp(94);

    var state_a: UdpState = undefined;
    try state_a.init(sa.allocator(), make_test_udp_config(val_a.public_key, 1));
    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 32,
        .segment_len_max = packet.v1_default_segment_len,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const validators = [_]assigner.ValidatorStake{
        .{ .node = proposer.public_key, .stake = 100 },
        .{ .node = val_a.public_key, .stake = 200 },
        .{ .node = val_b.public_key, .stake = 200 },
    };
    const ev = [_]EpochValidators{.{ .epoch = 1, .validators = &validators }};
    const env_val = HandleEnv{
        .now_unix_ts_ms = 800_500,
        .sender = proposer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const val_builder = packet.MessageBuilder{
        .keypair = &proposer,
        .unix_ts_ms = 800_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const msg = [_]u8{0x55} ** 2400;
    const v1_cnt = try val_builder.build_v1_primary(1, 40, &validators, &msg, &scratch);
    try std.testing.expect(v1_cnt >= 1);
    const val_out = state_a.handle_packet(scratch.packets[0].data, &env_val);
    try std.testing.expectEqual(PacketOutcome.Status.pending, val_out.status);
    try std.testing.expectEqual(@as(u32, 0), state_a.signature_cache.window_count);

    const env_pub = HandleEnv{
        .now_unix_ts_ms = 800_500,
        .sender = public_peer.public_key,
        .epoch_validators = &ev,
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const pub_builder = packet.MessageBuilder{
        .keypair = &public_peer,
        .unix_ts_ms = 800_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(1),
    };
    const p1 = try pub_builder.build_v0_unicast(
        .{ .primary = 1 },
        &val_a.public_key,
        "public-1",
        &scratch,
    );
    try std.testing.expect(p1 >= 1);
    try std.testing.expectEqual(
        PacketOutcome.Status.decoded,
        state_a.handle_packet(scratch.packets[0].data, &env_pub).status,
    );
    try std.testing.expectEqual(@as(u32, 1), state_a.signature_cache.window_count);

    const p2 = try pub_builder.build_v0_unicast(
        .{ .primary = 1 },
        &val_a.public_key,
        "public-2",
        &scratch,
    );
    try std.testing.expect(p2 >= 1);
    try std.testing.expectEqual(
        PacketOutcome.Status.dropped_rate_limited,
        state_a.handle_packet(scratch.packets[0].data, &env_pub).status,
    );
}

test "DIV-018: V0 unicast rejects inner author mismatch against env.sender" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const self_kp = make_test_kp(90);
    const inner_signer = make_test_kp(91);
    const transport_peer = make_test_kp(92);

    var state: UdpState = undefined;
    try state.init(sa.allocator(), make_test_udp_config(self_kp.public_key, 1000));
    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 16,
        .segment_len_max = 1440,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const payload = [_]u8{0xab} ** 2400;
    const builder = packet.MessageBuilder{
        .keypair = &inner_signer,
        .unix_ts_ms = 700_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const pkt_cnt = try builder.build_v0_unicast(
        .{ .primary = 1 },
        &self_kp.public_key,
        &payload,
        &scratch,
    );
    try std.testing.expect(pkt_cnt >= 2);

    const env_spoof = HandleEnv{
        .now_unix_ts_ms = 700_500,
        .sender = transport_peer.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const rej = state.handle_packet(scratch.packets[0].data, &env_spoof);
    try std.testing.expectEqual(PacketOutcome.Status.dropped_invalid_sender, rej.status);
    try std.testing.expectEqual(@as(u16, 0), state.decoder_cache.pending_count(.p2p));

    const env_honest = HandleEnv{
        .now_unix_ts_ms = 700_500,
        .sender = inner_signer.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    var decoded_len: usize = 0;
    for (scratch.packets[0..pkt_cnt]) |pkt| {
        const out = state.handle_packet(pkt.data, &env_honest);
        if (out.decoded) |dec| {
            try std.testing.expect(dec.author.eql(&inner_signer.public_key));
            try std.testing.expectEqualSlices(u8, &payload, dec.app_message);
            decoded_len = dec.app_message.len;
        }
    }
    try std.testing.expectEqual(payload.len, decoded_len);
}

test "DIV-017: set_signature_cache_seed overrides default Wyhash seed before first insertion" {
    const backing = try std.testing.allocator.alloc(u8, 8 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    const self_kp = make_test_kp(93);
    const sender_kp = make_test_kp(94);
    var state: UdpState = undefined;
    try state.init(sa.allocator(), make_test_udp_config(self_kp.public_key, 1000));
    const default_seed = state.signature_cache.hash_seed;
    const secret_seed: u64 = default_seed ^ 0x9e37_79b9_7f4a_7c15;
    state.set_signature_cache_seed(secret_seed);
    try std.testing.expectEqual(secret_seed, state.signature_cache.hash_seed);

    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 8,
        .segment_len_max = 1440,
        .raptor_arena_bytes = 256 * 1024,
        .merkle_depth_cap = 10,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const builder = packet.MessageBuilder{
        .keypair = &sender_kp,
        .unix_ts_ms = 800_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = assigner.Redundancy.from_u8(2),
    };
    const pkt_cnt = try builder.build_v0_unicast(
        .{ .primary = 1 },
        &self_kp.public_key,
        "seeded-sigcache-payload",
        &scratch,
    );
    try std.testing.expect(pkt_cnt >= 1);
    const env = HandleEnv{
        .now_unix_ts_ms = 800_500,
        .sender = sender_kp.public_key,
        .epoch_validators = &.{},
        .secondary_groups = &.{},
        .proposer_checker = ProposerChecker.allow_all(),
    };
    const first = state.handle_packet(scratch.packets[0].data, &env);
    try std.testing.expectEqual(PacketOutcome.Status.decoded, first.status);
    try std.testing.expectEqual(@as(u32, 1), state.signature_cache.count);
    _ = state.handle_packet(scratch.packets[0].data, &env);
    try std.testing.expectEqual(@as(u64, 1), state.signature_cache.hits_count);
}
