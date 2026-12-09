const std = @import("std");
const stdx = @import("stdx");
const merkle = @import("merkle");
const crypto = @import("crypto");
const assigner = @import("assigner.zig");
const packet = @import("packet.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const cache_max_future_rounds: u64 = 100;
pub const cache_max_past_rounds: u64 = 100;
pub const author_quota_during_sync: u16 = 512;
pub const author_quota_during_live: u16 = 32;
pub const published_rounds_cap: u16 = 100;

comptime {
    comptime_assert(cache_max_future_rounds == 100);
    comptime_assert(cache_max_past_rounds == 100);
    comptime_assert(author_quota_during_sync == 512);
    comptime_assert(author_quota_during_live == 32);
    comptime_assert(published_rounds_cap == 100);
}

/// Non-fatal errors returned on duplicate or regressed round updates (`DIV-008`).
pub const UpdateRoundError = error{
    RoundRepeated,
    RoundRegressed,
};

pub const ChunkCommitmentClaim = struct {
    round: u64,
    global_merkle_root: merkle.Hash20,
    app_message_len: u32,
    unix_ts_ms: u64,

    pub fn from_chunk(chunk: *const packet.ValidatedChunk) ?ChunkCommitmentClaim {
        assert(chunk.app_message_len > 0);
        const round: u64 = switch (chunk.encoding_scheme) {
            .deterministic25 => |r| r,
            .unspecified => return null,
        };
        const root = chunk.global_merkle_root() orelse return null;
        assert(root.len == 20);
        return .{
            .round = round,
            .global_merkle_root = root,
            .app_message_len = chunk.app_message_len,
            .unix_ts_ms = chunk.unix_ts_ms,
        };
    }

    pub fn eql(self: *const ChunkCommitmentClaim, other: *const ChunkCommitmentClaim) bool {
        assert(self.app_message_len > 0);
        assert(other.app_message_len > 0);
        return self.round == other.round and
            self.app_message_len == other.app_message_len and
            self.unix_ts_ms == other.unix_ts_ms and
            std.mem.eql(u8, &self.global_merkle_root, &other.global_merkle_root);
    }
};

pub const EncodingCommitment = struct {
    claim: ChunkCommitmentClaim,
    conflict_seen: bool,
};

/// Single round entry holding first-seen equivocation commitment and cached chunk routing.
pub const RoundSlot = struct {
    active: bool,
    round: u64,
    publisher: crypto.PublicKey,
    has_commitment: bool,
    commitment: EncodingCommitment,
    has_assignment: bool,
    assignment: assigner.ChunkAssignment,

    pub fn clear(self: *RoundSlot) void {
        assert(self.assignment.nodes.len > 0);
        self.active = false;
        self.has_commitment = false;
        self.has_assignment = false;
        self.assignment.reset();
        assert(!self.active);
    }

    /// Commits to the first deterministic encoding claim seen for this slot.
    /// Returns `false` if a conflicting claim arrives (publisher equivocation).
    pub fn try_commit(self: *RoundSlot, chunk: *const packet.ValidatedChunk) bool {
        assert(self.active);
        const claim = ChunkCommitmentClaim.from_chunk(chunk) orelse return true;
        if (!self.has_commitment) {
            self.commitment = .{ .claim = claim, .conflict_seen = false };
            self.has_commitment = true;
            assert(self.has_commitment);
            return true;
        }
        if (self.commitment.claim.eql(&claim)) return true;
        self.commitment.conflict_seen = true;
        assert(self.commitment.conflict_seen);
        return false;
    }

    pub fn resolve_primary_routing(
        self: *RoundSlot,
        validators: []const assigner.ValidatorStake,
        chunk: *const packet.ValidatedChunk,
        stake_scratch: []assigner.ValidatorStake,
        rem_scratch: []assigner.RemainingObligation,
    ) ?assigner.ChunkRouting {
        assert(self.active);
        assert(chunk.broadcast_mode == .primary);
        if (!self.has_assignment) {
            const round: u64 = switch (chunk.encoding_scheme) {
                .deterministic25 => |r| r,
                .unspecified => return null,
            };
            const depth = packet.canonical_tree_depth_primary(
                chunk.app_message_len,
                @intCast(validators.len),
            ) orelse return null;
            var part = assigner.StakePartition.init_excluding_author(
                stake_scratch,
                validators,
                &chunk.author,
            ) catch return null;
            const comp = chunk.author.to_compressed();
            const seed = assigner.derive_seed(round, chunk.unix_ts_ms, &comp);
            part.shuffle(&seed);

            const sym_len = packet.v1_symbol_len_for_depth(depth);
            const base = packet.div_ceil_u32(chunk.app_message_len, sym_len);
            part.assign(
                base,
                packet.v1_default_redundancy,
                rem_scratch,
                &self.assignment,
            ) catch return null;
            self.has_assignment = true;
        }
        return self.assignment.resolve_chunk_id(chunk.chunk_id);
    }

    pub fn resolve_secondary_routing(
        self: *RoundSlot,
        full_nodes: []const crypto.PublicKey,
        chunk: *const packet.ValidatedChunk,
        nodes_scratch: []crypto.PublicKey,
    ) ?assigner.ChunkRouting {
        assert(self.active);
        assert(chunk.broadcast_mode == .secondary);
        if (!self.has_assignment) {
            const round: u64 = switch (chunk.encoding_scheme) {
                .deterministic25 => |r| r,
                .unspecified => return null,
            };
            const depth = packet.canonical_tree_depth_secondary(chunk.app_message_len) orelse {
                return null;
            };
            var part = assigner.EvenPartition.init(nodes_scratch, full_nodes) catch return null;
            const comp = chunk.author.to_compressed();
            const seed = assigner.derive_seed(round, chunk.unix_ts_ms, &comp);
            part.shuffle(&seed);

            const sym_len = packet.v1_symbol_len_for_depth(depth);
            const base = packet.div_ceil_u32(chunk.app_message_len, sym_len);
            part.assign(base, packet.v1_default_redundancy, &self.assignment) catch return null;
            self.has_assignment = true;
        }
        return self.assignment.resolve_chunk_id(chunk.chunk_id);
    }
};

const AuthorQuotaEntry = struct {
    active: bool,
    author: crypto.PublicKey,
    remaining: u16,
};

pub const RoundInfoCacheConfig = struct {
    primary_slots_cap: u16,
    secondary_slots_cap: u16,
    author_quota_cap: u16,
    assignment_nodes_cap: u16,
    assignment_chunks_cap: u16,
};

/// Static-memory round commitment, routing, and per-author quota cache.
pub const RoundInfoCache = struct {
    has_current_round: bool,
    current_round: u64,
    primary_slots: []RoundSlot,
    secondary_slots: []RoundSlot,
    author_quotas: []AuthorQuotaEntry,

    pub fn init(
        target: *RoundInfoCache,
        gpa: std.mem.Allocator,
        config: RoundInfoCacheConfig,
    ) !void {
        assert(config.primary_slots_cap > 0);
        assert(config.secondary_slots_cap > 0);
        assert(config.author_quota_cap > 0);
        assert(config.assignment_nodes_cap > 0);
        assert(config.assignment_chunks_cap > 0);

        const primary_slots = try alloc_slots(
            gpa,
            config.primary_slots_cap,
            config.assignment_nodes_cap,
            config.assignment_chunks_cap,
        );
        const secondary_slots = try alloc_slots(
            gpa,
            config.secondary_slots_cap,
            config.assignment_nodes_cap,
            config.assignment_chunks_cap,
        );
        const author_quotas = try gpa.alloc(AuthorQuotaEntry, config.author_quota_cap);
        for (author_quotas) |*entry| {
            entry.active = false;
            entry.remaining = 0;
        }

        target.* = .{
            .has_current_round = false,
            .current_round = 0,
            .primary_slots = primary_slots,
            .secondary_slots = secondary_slots,
            .author_quotas = author_quotas,
        };
    }

    /// Advances the local consensus round, evicts out-of-window entries, and replenishes quotas.
    /// Returns `error.RoundRepeated` or `error.RoundRegressed` without panicking (`DIV-008`).
    pub fn update_current_round(self: *RoundInfoCache, round: u64) UpdateRoundError!void {
        if (self.has_current_round) {
            if (round == self.current_round) return error.RoundRepeated;
            if (round < self.current_round) return error.RoundRegressed;
        }
        assert(!self.has_current_round or round > self.current_round);

        self.has_current_round = true;
        self.current_round = round;

        const future_cutoff = std.math.add(u64, round, cache_max_future_rounds) catch null;
        const past_cutoff = if (round >= cache_max_past_rounds)
            round - cache_max_past_rounds
        else
            null;

        evict_slots_outside_window(self.primary_slots, past_cutoff, future_cutoff);
        evict_slots_outside_window(self.secondary_slots, past_cutoff, future_cutoff);

        for (self.author_quotas) |*entry| {
            entry.active = false;
            entry.remaining = 0;
        }
        assert(self.current_round == round);
    }

    pub fn get_primary(self: *const RoundInfoCache, round: u64) ?*const RoundSlot {
        assert(self.primary_slots.len > 0);
        for (self.primary_slots) |*slot| {
            if (slot.active and slot.round == round) return slot;
        }
        assert(!self.has_current_round or self.current_round <= std.math.maxInt(u64));
        return null;
    }

    pub fn get_or_insert_primary(
        self: *RoundInfoCache,
        round: u64,
        author: *const crypto.PublicKey,
    ) ?*RoundSlot {
        assert(self.primary_slots.len > 0);
        for (self.primary_slots) |*slot| {
            if (slot.active and slot.round == round) return slot;
        }
        if (!self.is_round_in_window(round)) return null;
        const free_slot = find_free_slot(self.primary_slots) orelse return null;
        if (!self.deduct_author_quota(author)) return null;

        free_slot.clear();
        free_slot.active = true;
        free_slot.round = round;
        free_slot.publisher = author.*;
        assert(free_slot.active);
        return free_slot;
    }

    pub fn get_secondary(
        self: *const RoundInfoCache,
        publisher: *const crypto.PublicKey,
        round: u64,
    ) ?*const RoundSlot {
        assert(self.secondary_slots.len > 0);
        for (self.secondary_slots) |*slot| {
            if (slot.active and slot.round == round and slot.publisher.eql(publisher)) return slot;
        }
        assert(self.secondary_slots.len > 0);
        return null;
    }

    pub fn get_or_insert_secondary(
        self: *RoundInfoCache,
        publisher: *const crypto.PublicKey,
        round: u64,
    ) ?*RoundSlot {
        assert(self.secondary_slots.len > 0);
        if (!self.is_round_in_window(round)) return null;

        for (self.secondary_slots) |*slot| {
            if (slot.active and slot.round == round and slot.publisher.eql(publisher)) return slot;
        }
        const free_slot = find_free_slot(self.secondary_slots) orelse return null;
        if (!self.deduct_author_quota(publisher)) return null;

        free_slot.clear();
        free_slot.active = true;
        free_slot.round = round;
        free_slot.publisher = publisher.*;
        assert(free_slot.active);
        return free_slot;
    }

    fn is_round_in_window(self: *const RoundInfoCache, round: u64) bool {
        if (!self.has_current_round) return true;
        const max_round = std.math.add(u64, self.current_round, cache_max_future_rounds) catch
            std.math.maxInt(u64);
        const min_round = if (self.current_round >= cache_max_past_rounds)
            self.current_round - cache_max_past_rounds
        else
            0;
        assert(min_round <= max_round);
        assert(self.current_round >= min_round);
        return round >= min_round and round <= max_round;
    }

    fn deduct_author_quota(self: *RoundInfoCache, author: *const crypto.PublicKey) bool {
        assert(self.author_quotas.len > 0);
        var free_idx: ?usize = null;
        for (self.author_quotas, 0..) |*entry, idx| {
            if (entry.active) {
                if (entry.author.eql(author)) {
                    if (entry.remaining == 0) return false;
                    entry.remaining -= 1;
                    return true;
                }
            } else if (free_idx == null) {
                free_idx = idx;
            }
        }
        const slot_idx = free_idx orelse return false;
        const initial: u16 = if (!self.has_current_round)
            author_quota_during_sync - 1
        else
            author_quota_during_live - 1;
        self.author_quotas[slot_idx] = .{
            .active = true,
            .author = author.*,
            .remaining = initial,
        };
        assert(self.author_quotas[slot_idx].active);
        return true;
    }
};

fn alloc_slots(
    gpa: std.mem.Allocator,
    slot_cap: u16,
    nodes_cap: u16,
    chunks_cap: u16,
) ![]RoundSlot {
    assert(slot_cap > 0);
    assert(nodes_cap > 0 and chunks_cap > 0);

    const slots = try gpa.alloc(RoundSlot, slot_cap);
    const all_nodes = try gpa.alloc(crypto.PublicKey, @as(usize, slot_cap) * @as(usize, nodes_cap));
    const all_targets = try gpa.alloc(u16, @as(usize, slot_cap) * @as(usize, chunks_cap));

    for (slots, 0..) |*slot, idx| {
        const n_start = idx * @as(usize, nodes_cap);
        const t_start = idx * @as(usize, chunks_cap);
        slot.* = .{
            .active = false,
            .round = 0,
            .publisher = undefined,
            .has_commitment = false,
            .commitment = undefined,
            .has_assignment = false,
            .assignment = assigner.ChunkAssignment.init_buffers(
                all_nodes[n_start .. n_start + nodes_cap],
                all_targets[t_start .. t_start + chunks_cap],
            ),
        };
    }
    return slots;
}

fn find_free_slot(slots: []RoundSlot) ?*RoundSlot {
    assert(slots.len > 0);
    for (slots) |*slot| {
        if (!slot.active) return slot;
    }
    assert(slots[0].active);
    return null;
}

fn evict_slots_outside_window(
    slots: []RoundSlot,
    past_cutoff: ?u64,
    future_cutoff: ?u64,
) void {
    assert(slots.len > 0);
    var evicted: u32 = 0;
    for (slots) |*slot| {
        if (!slot.active) continue;
        const too_future = if (future_cutoff) |fc| slot.round >= fc else false;
        const too_past = if (past_cutoff) |pc| slot.round < pc else false;
        if (too_future or too_past) {
            slot.clear();
            evicted += 1;
        }
    }
    assert(evicted <= slots.len);
}

/// Bounded self-equivocation guard tracking up to 100 published rounds.
pub const PublishedRounds = struct {
    rounds: [published_rounds_cap]u64,
    count: u16,

    pub fn init() PublishedRounds {
        const pr = PublishedRounds{
            .rounds = [_]u64{0} ** published_rounds_cap,
            .count = 0,
        };
        assert(pr.count == 0);
        assert(pr.rounds.len == published_rounds_cap);
        return pr;
    }

    /// Claims `round`, returning `false` if already published (prevents self-equivocation).
    pub fn try_claim(self: *PublishedRounds, round: u64) bool {
        assert(self.count <= published_rounds_cap);
        var pos: u16 = 0;
        while (pos < self.count) : (pos += 1) {
            if (self.rounds[pos] == round) return false;
            if (self.rounds[pos] > round) break;
        }

        if (self.count < published_rounds_cap) {
            var move: u16 = self.count;
            while (move > pos) : (move -= 1) {
                self.rounds[move] = self.rounds[move - 1];
            }
            self.rounds[pos] = round;
            self.count += 1;
            assert(self.count <= published_rounds_cap);
            return true;
        }

        // Cache full: inserting `round` then dropping smallest (`pop_first`).
        if (pos == 0) return true;
        var shift: u16 = 0;
        while (shift + 1 < pos) : (shift += 1) {
            self.rounds[shift] = self.rounds[shift + 1];
        }
        self.rounds[pos - 1] = round;
        assert(self.count == published_rounds_cap);
        return true;
    }
};

fn test_author(seed: u8) crypto.PublicKey {
    assert(seed != 0);
    var secret = [_]u8{0} ** 32;
    secret[31] = seed;
    const kp = crypto.KeyPair.from_secret_bytes(&secret) catch unreachable;
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    return kp.public_key;
}

fn test_v1_chunk(
    author: crypto.PublicKey,
    round: u64,
    root_byte: u8,
    app_len: u32,
    ts_ms: u64,
) packet.ValidatedChunk {
    assert(app_len > 0);
    assert(root_byte != 0);
    return .{
        .symbol_payload = "x",
        .raw_packet = "x",
        .signature_raw = [_]u8{0} ** 65,
        .author = author,
        .group_id = .{ .primary = 1 },
        .unix_ts_ms = ts_ms,
        .app_message_hash = null,
        .merkle_root = [_]u8{root_byte} ** 20,
        .app_message_len = app_len,
        .encoding_scheme = .{ .deterministic25 = round },
        .broadcast_mode = .primary,
        .recipient_hash = null,
        .chunk_id = 0,
        .num_source_symbols = 1,
        .encoded_symbol_capacity = 4,
        .signed_over = .{ .v1 = [_]u8{0} ** packet.v1_header_bytes },
    };
}

test "round_info window, eviction, quota, commitment equivocation, and DIV-008" {
    const backing = try std.testing.allocator.alloc(u8, 256 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    var cache: RoundInfoCache = undefined;
    try cache.init(sa.allocator(), .{
        .primary_slots_cap = 64,
        .secondary_slots_cap = 16,
        .author_quota_cap = 16,
        .assignment_nodes_cap = 8,
        .assignment_chunks_cap = 32,
    });
    sa.seal();

    const a1 = test_author(1);
    const a2 = test_author(2);

    // Pre-sync inserts accept any round.
    try std.testing.expect(cache.get_or_insert_primary(10, &a1) != null);
    try std.testing.expect(cache.get_or_insert_primary(199, &a1) != null);
    try std.testing.expect(cache.get_or_insert_primary(200, &a1) != null);

    // Advance round to 100: evicts >= 200 (future cutoff) and keeps 10..199.
    try cache.update_current_round(100);
    try std.testing.expect(cache.get_primary(199) != null);
    try std.testing.expect(cache.get_primary(200) == null);

    // DIV-008: repeated or regressed round returns explicit error instead of panicking.
    try std.testing.expectError(error.RoundRepeated, cache.update_current_round(100));
    try std.testing.expectError(error.RoundRegressed, cache.update_current_round(99));
    try std.testing.expectEqual(@as(u64, 100), cache.current_round);

    // Window bounds: [curr - 100, curr + 100].
    try cache.update_current_round(200);
    try std.testing.expect(cache.get_or_insert_primary(300, &a1) != null);
    try std.testing.expect(cache.get_or_insert_primary(301, &a1) == null);
    try std.testing.expect(cache.get_or_insert_primary(100, &a1) != null);
    try std.testing.expect(cache.get_or_insert_primary(99, &a1) == null);

    // Equivocation guard: first claim wins; conflicting root, len, or ts rejected.
    const slot = cache.get_or_insert_primary(205, &a2).?;
    const c_good = test_v1_chunk(a2, 205, 0xaa, 1000, 5000);
    const c_bad_root = test_v1_chunk(a2, 205, 0xbb, 1000, 5000);
    const c_bad_len = test_v1_chunk(a2, 205, 0xaa, 2000, 5000);
    const c_bad_ts = test_v1_chunk(a2, 205, 0xaa, 1000, 5001);
    try std.testing.expect(slot.try_commit(&c_good));
    try std.testing.expect(!slot.try_commit(&c_bad_root));
    try std.testing.expect(!slot.try_commit(&c_bad_len));
    try std.testing.expect(!slot.try_commit(&c_bad_ts));
    try std.testing.expect(slot.try_commit(&c_good));

    // Per-author live quota (32 slots) enforced and replenished on round advance.
    try cache.update_current_round(1000);
    var i: u64 = 0;
    while (i < author_quota_during_live) : (i += 1) {
        try std.testing.expect(cache.get_or_insert_primary(1000 + i, &a1) != null);
    }
    const over_round: u64 = 1000 + author_quota_during_live;
    try std.testing.expect(cache.get_or_insert_primary(over_round, &a1) == null);
    try cache.update_current_round(1001);
    try std.testing.expect(cache.get_or_insert_primary(over_round, &a1) != null);
}

test "published_rounds prevents self-equivocation and evicts oldest past cap 100" {
    var pub_rounds = PublishedRounds.init();
    var r: u64 = 1;
    while (r <= published_rounds_cap) : (r += 1) {
        try std.testing.expect(pub_rounds.try_claim(r));
        try std.testing.expect(!pub_rounds.try_claim(r));
    }
    // Claiming 101 evicts round 1 while retaining 2..=101.
    try std.testing.expect(pub_rounds.try_claim(published_rounds_cap + 1));
    try std.testing.expect(!pub_rounds.try_claim(published_rounds_cap));
    try std.testing.expect(!pub_rounds.try_claim(published_rounds_cap + 1));
    try std.testing.expect(pub_rounds.try_claim(1));
}
