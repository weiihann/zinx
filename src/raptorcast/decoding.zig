const std = @import("std");
const stdx = @import("stdx");
const merkle = @import("merkle");
const raptor = @import("raptor");
const crypto = @import("crypto");
const packet = @import("packet.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

/// Setup cost grows with K; defer `ManagedDecoder` activation until `ceil(K / 8)` symbols arrive.
pub const decoder_setup_divisor: u16 = 8;

comptime {
    comptime_assert(decoder_setup_divisor == 8);
    comptime_assert(raptor.max_triples == 65521);
}

pub const MessageTier = enum(u8) {
    broadcast,
    validator,
    p2p,
};

pub const MessageIdKind = enum(u8) {
    app_message_hash,
    global_merkle_root,
};

pub const CacheKey = struct {
    author_hash: crypto.NodeIdHash,
    id_kind: MessageIdKind,
    id_bytes: merkle.Hash20,
    unix_ts_ms: u64,

    pub fn from_chunk(chunk: *const packet.ValidatedChunk) CacheKey {
        assert(chunk.app_message_len > 0);
        const author_hash = chunk.author.node_id_hash();
        if (chunk.global_merkle_root()) |root| {
            return .{
                .author_hash = author_hash,
                .id_kind = .global_merkle_root,
                .id_bytes = root,
                .unix_ts_ms = chunk.unix_ts_ms,
            };
        }
        const app_hash = chunk.app_message_hash orelse unreachable;
        assert(app_hash.len == 20);
        return .{
            .author_hash = author_hash,
            .id_kind = .app_message_hash,
            .id_bytes = app_hash,
            .unix_ts_ms = chunk.unix_ts_ms,
        };
    }

    pub fn eql(self: *const CacheKey, other: *const CacheKey) bool {
        assert(self.author_hash.len == 20);
        assert(other.author_hash.len == 20);
        return self.unix_ts_ms == other.unix_ts_ms and
            self.id_kind == other.id_kind and
            std.mem.eql(u8, &self.author_hash, &other.author_hash) and
            std.mem.eql(u8, &self.id_bytes, &other.id_bytes);
    }
};

pub const DecodingContext = struct {
    now_unix_ts_ms: u64,
    validator_set_size: ?u16,
    author_is_validator: bool,
};

pub const TryDecodeError = error{
    InvalidSymbolLength,
    InvalidSymbolId,
    InvalidAppMessageLength,
    DuplicateSymbol,
    NonCanonicalSymbolLength,
    InvalidDecoderParameter,
    CapacityExceeded,
    UnableToReconstructSourceData,
    MessageTainted,
    OutputBufferTooSmall,
};

pub const DecodedMessage = struct {
    author: crypto.PublicKey,
    app_message: []const u8,
};

pub const TryDecodeStatus = union(enum) {
    rejected_by_cache,
    recently_decoded,
    needs_more_symbols,
    decoded: DecodedMessage,
};

pub const TierPoolConfig = struct {
    slot_cap: u16,
    min_slots_per_author: u16,
    max_bytes_per_author: u64,
    max_total_bytes: u64,
    slot_arena_bytes: u32,
    staging_symbols_cap: u16,
    symbol_bytes_max: u16,
    seen_esis_cap: u32,
};

pub const DecoderCacheConfig = struct {
    /// Synchronized directly with `UdpState.max_age_ms` (`DIV-009`).
    udp_message_max_age_ms: u64,
    recently_decoded_cap: u16,
    recently_decoded_seen_esis_cap: u32,
    broadcast_tier: TierPoolConfig,
    validator_tier: TierPoolConfig,
    p2p_tier: TierPoolConfig,
};

/// Real static memory required to host a `raptor.ManagedDecoder` (`DIV-012`).
pub fn estimate_decoder_bytes(
    num_source_symbols: u16,
    encoded_symbol_cap: u32,
    symbol_len: u32,
) ?u64 {
    assert(symbol_len > 0);
    const params = raptor.CodeParameters.init(num_source_symbols) catch return null;
    const redundant: u32 = params.num_redundant_intermediate_symbols();
    const max_buffers: u32 = std.math.add(u32, redundant, encoded_symbol_cap) catch return null;
    if (max_buffers > std.math.maxInt(u16)) return null;

    const l: u64 = params.num_intermediate_symbols;
    const mb: u64 = max_buffers;
    const row_words: u64 = (l + 63) / 64;
    const col_words: u64 = (mb + 63) / 64;

    const payload = mb * @as(u64, symbol_len);
    const bitsets = (mb * row_words + l * col_words + 2 * row_words) * 8;
    const meta_and_heaps = mb * (8 + 2 + 32) + l * 4 + 1024;
    const total = payload + bitsets + meta_and_heaps;
    assert(total >= payload);
    return total;
}

/// Static-memory lazy decoder slot: stages up to `ceil(K / 8)` symbols before activating
/// `raptor.ManagedDecoder` inside its own pre-allocated `decoder_arena`.
pub const LazyDecoder = struct {
    phase: Phase,
    num_source_symbols: u16,
    encoded_symbol_cap: u32,
    symbol_len: u32,
    countdown: u16,
    staged_count: u16,
    staged_esis: []u16,
    staged_data: []u8,
    symbol_bytes_max: u16,
    decoder_arena: []u8,
    decoder: raptor.ManagedDecoder,

    pub const Phase = enum(u8) {
        idle,
        collecting,
        decoding,
    };

    pub fn init_buffers(
        staged_esis: []u16,
        staged_data: []u8,
        symbol_bytes_max: u16,
        decoder_arena: []u8,
    ) LazyDecoder {
        assert(symbol_bytes_max > 0);
        assert(staged_data.len >= @as(usize, staged_esis.len) * @as(usize, symbol_bytes_max));
        return .{
            .phase = .idle,
            .num_source_symbols = 0,
            .encoded_symbol_cap = 0,
            .symbol_len = 0,
            .countdown = 0,
            .staged_count = 0,
            .staged_esis = staged_esis,
            .staged_data = staged_data,
            .symbol_bytes_max = symbol_bytes_max,
            .decoder_arena = decoder_arena,
            .decoder = undefined,
        };
    }

    pub fn start(
        self: *LazyDecoder,
        num_source_symbols: u16,
        encoded_symbol_cap: u32,
        symbol_len: u32,
    ) TryDecodeError!void {
        assert(num_source_symbols >= raptor.source_symbols_min);
        if (symbol_len == 0 or symbol_len > self.symbol_bytes_max) {
            return error.InvalidSymbolLength;
        }
        const countdown: u16 = @intCast(packet.div_ceil_u32(
            num_source_symbols,
            decoder_setup_divisor,
        ));
        if (countdown > self.staged_esis.len) return error.CapacityExceeded;

        self.phase = .collecting;
        self.num_source_symbols = num_source_symbols;
        self.encoded_symbol_cap = encoded_symbol_cap;
        self.symbol_len = symbol_len;
        self.countdown = countdown;
        self.staged_count = 0;
        assert(self.countdown >= 1);
    }

    pub fn reset(self: *LazyDecoder) void {
        assert(self.symbol_bytes_max > 0);
        self.phase = .idle;
        self.staged_count = 0;
        self.countdown = 0;
        assert(self.phase == .idle);
    }

    pub fn receive_symbol(
        self: *LazyDecoder,
        symbol: []const u8,
        esi: u32,
    ) TryDecodeError!void {
        assert(self.phase == .collecting or self.phase == .decoding);
        if (esi >= raptor.max_triples) return error.InvalidSymbolId;
        if (symbol.len != self.symbol_len) return error.InvalidSymbolLength;

        if (self.phase == .decoding) {
            self.decoder.received_encoded_symbol(symbol, esi) catch |err| {
                return map_raptor_error(err);
            };
            return;
        }

        if (self.staged_count >= self.staged_esis.len) return error.CapacityExceeded;
        const idx: usize = self.staged_count;
        const off: usize = idx * @as(usize, self.symbol_bytes_max);
        self.staged_esis[idx] = @intCast(esi);
        @memcpy(self.staged_data[off .. off + symbol.len], symbol);
        self.staged_count += 1;

        if (self.countdown > 0) self.countdown -= 1;
        if (self.countdown > 0) return;

        try self.activate_decoder();
        assert(self.phase == .decoding);
    }

    pub fn try_decode(self: *LazyDecoder) bool {
        assert(self.phase == .collecting or self.phase == .decoding);
        if (self.phase != .decoding) return false;
        const done = self.decoder.try_decode();
        assert(!done or self.decoder.decoding_done());
        return done;
    }

    pub fn reconstruct(self: *const LazyDecoder, out: []u8) ?u32 {
        assert(self.phase == .collecting or self.phase == .decoding);
        if (self.phase != .decoding) return null;
        assert(self.decoder.decoding_done());
        return self.decoder.reconstruct_source_data(out);
    }

    fn activate_decoder(self: *LazyDecoder) TryDecodeError!void {
        assert(self.phase == .collecting);
        assert(self.staged_count > 0);

        var slot_alloc: stdx.StaticAllocator = undefined;
        slot_alloc.init(self.decoder_arena);
        self.decoder.init(slot_alloc.allocator(), .{
            .num_source_symbols = self.num_source_symbols,
            .encoded_symbol_capacity = self.encoded_symbol_cap,
            .symbol_len = self.symbol_len,
        }) catch |err| return map_raptor_error(err);
        slot_alloc.seal();

        var i: u16 = 0;
        while (i < self.staged_count) : (i += 1) {
            const off: usize = @as(usize, i) * @as(usize, self.symbol_bytes_max);
            const sym = self.staged_data[off .. off + self.symbol_len];
            self.decoder.received_encoded_symbol(sym, self.staged_esis[i]) catch |err| {
                return map_raptor_error(err);
            };
        }
        self.phase = .decoding;
        self.staged_count = 0;
    }
};

const PendingSlot = struct {
    active: bool,
    key: CacheKey,
    author: crypto.PublicKey,
    app_message_len: u32,
    encoded_symbol_cap: u32,
    accounted_bytes: u64,
    seen_esis: []u64,
    lazy: LazyDecoder,

    fn clear(self: *PendingSlot) void {
        assert(self.seen_esis.len > 0);
        self.active = false;
        self.accounted_bytes = 0;
        self.lazy.reset();
        assert(!self.active);
    }
};

const RecentlyDecodedSlot = struct {
    active: bool,
    key: CacheKey,
    symbol_len: u32,
    app_message_len: u32,
    encoded_symbol_cap: u32,
    seen_esis: []u64,
    excess_chunk_count: u32,
    tainted: bool,
    lru_tick: u64,
};

const TierPool = struct {
    config: TierPoolConfig,
    slots: []PendingSlot,
    active_count: u16,
    used_bytes: u64,

    fn init(target: *TierPool, gpa: std.mem.Allocator, config: TierPoolConfig) !void {
        assert(config.slot_cap > 0);
        assert(config.slot_arena_bytes > 0);
        assert(config.seen_esis_cap > 0);

        const words_per_slot: usize = @intCast((config.seen_esis_cap + 63) / 64);
        const slots = try gpa.alloc(PendingSlot, config.slot_cap);
        const all_seen = try gpa.alloc(u64, @as(usize, config.slot_cap) * words_per_slot);
        const all_esis = try gpa.alloc(
            u16,
            @as(usize, config.slot_cap) * @as(usize, config.staging_symbols_cap),
        );
        const staging_bytes_per_slot: usize = @as(usize, config.staging_symbols_cap) *
            @as(usize, config.symbol_bytes_max);
        const all_staged = try gpa.alloc(u8, @as(usize, config.slot_cap) * staging_bytes_per_slot);
        const all_arenas = try gpa.alloc(
            u8,
            @as(usize, config.slot_cap) * @as(usize, config.slot_arena_bytes),
        );

        for (slots, 0..) |*slot, idx| {
            const seen_start = idx * words_per_slot;
            const esi_start = idx * @as(usize, config.staging_symbols_cap);
            const data_start = idx * staging_bytes_per_slot;
            const arena_start = idx * @as(usize, config.slot_arena_bytes);
            slot.* = .{
                .active = false,
                .key = undefined,
                .author = undefined,
                .app_message_len = 0,
                .encoded_symbol_cap = 0,
                .accounted_bytes = 0,
                .seen_esis = all_seen[seen_start .. seen_start + words_per_slot],
                .lazy = LazyDecoder.init_buffers(
                    all_esis[esi_start .. esi_start + config.staging_symbols_cap],
                    all_staged[data_start .. data_start + staging_bytes_per_slot],
                    config.symbol_bytes_max,
                    all_arenas[arena_start .. arena_start + config.slot_arena_bytes],
                ),
            };
        }

        target.* = .{
            .config = config,
            .slots = slots,
            .active_count = 0,
            .used_bytes = 0,
        };
    }

    fn find(self: *TierPool, key: *const CacheKey) ?*PendingSlot {
        assert(self.active_count <= self.slots.len);
        for (self.slots) |*slot| {
            if (slot.active and slot.key.eql(key)) return slot;
        }
        assert(self.used_bytes <= self.config.max_total_bytes);
        return null;
    }

    fn release(self: *TierPool, slot: *PendingSlot) void {
        assert(slot.active);
        assert(self.active_count > 0);
        assert(self.used_bytes >= slot.accounted_bytes);
        self.used_bytes -= slot.accounted_bytes;
        self.active_count -= 1;
        slot.clear();
    }

    fn prune_expired(self: *TierPool, now_unix_ts_ms: u64, max_age_ms: u64) u16 {
        assert(self.active_count <= self.slots.len);
        if (now_unix_ts_ms <= max_age_ms) return 0;
        const threshold: u64 = now_unix_ts_ms - max_age_ms;

        var removed: u16 = 0;
        for (self.slots) |*slot| {
            if (slot.active and slot.key.unix_ts_ms < threshold) {
                self.release(slot);
                removed += 1;
            }
        }
        assert(self.active_count <= self.slots.len);
        return removed;
    }

    fn make_room(
        self: *TierPool,
        author: *const crypto.PublicKey,
        needed_bytes: u64,
        now_unix_ts_ms: u64,
        max_age_ms: u64,
    ) bool {
        assert(needed_bytes > 0);
        if (needed_bytes > self.config.max_total_bytes) return false;
        if (needed_bytes > self.config.max_bytes_per_author) return false;

        _ = self.prune_expired(now_unix_ts_ms, max_age_ms);
        self.evict_author_to_fit(author, needed_bytes);

        var guard: u16 = 0;
        while ((self.active_count >= self.config.slot_cap or
            self.used_bytes + needed_bytes > self.config.max_total_bytes) and
            guard <= self.config.slot_cap) : (guard += 1)
        {
            const victim = self.select_oldest_victim() orelse break;
            self.release(victim);
        }
        assert(self.active_count <= self.config.slot_cap);
        return self.active_count < self.config.slot_cap and
            self.used_bytes + needed_bytes <= self.config.max_total_bytes;
    }

    fn evict_author_to_fit(
        self: *TierPool,
        author: *const crypto.PublicKey,
        needed_bytes: u64,
    ) void {
        assert(self.active_count <= self.slots.len);
        var guard: u16 = 0;
        while (guard <= self.config.slot_cap) : (guard += 1) {
            var count: u16 = 0;
            var bytes: u64 = 0;
            var oldest: ?*PendingSlot = null;
            for (self.slots) |*slot| {
                if (!slot.active or !slot.author.eql(author)) continue;
                count += 1;
                bytes += slot.accounted_bytes;
                if (oldest == null or slot.key.unix_ts_ms < oldest.?.key.unix_ts_ms) {
                    oldest = slot;
                }
            }
            const over_slots = count >= self.config.min_slots_per_author;
            const over_bytes = bytes + needed_bytes > self.config.max_bytes_per_author;
            if (!over_slots and !over_bytes) break;
            const victim = oldest orelse break;
            self.release(victim);
        }
        assert(guard <= self.config.slot_cap);
    }

    fn select_oldest_victim(self: *TierPool) ?*PendingSlot {
        assert(self.active_count <= self.slots.len);
        var oldest: ?*PendingSlot = null;
        for (self.slots) |*slot| {
            if (!slot.active) continue;
            if (oldest == null or slot.key.unix_ts_ms < oldest.?.key.unix_ts_ms) {
                oldest = slot;
            }
        }
        assert((oldest == null) == (self.active_count == 0));
        return oldest;
    }

    fn acquire_free_slot(self: *TierPool) ?*PendingSlot {
        assert(self.active_count <= self.slots.len);
        for (self.slots) |*slot| {
            if (!slot.active) return slot;
        }
        assert(self.active_count == self.slots.len);
        return null;
    }
};

/// Three-tier static-memory RaptorCast decoder cache enforcing `DIV-009` and `DIV-012`.
pub const DecoderCache = struct {
    udp_message_max_age_ms: u64,
    broadcast: TierPool,
    validator: TierPool,
    p2p: TierPool,
    recently_decoded: []RecentlyDecodedSlot,
    recently_decoded_seen_cap: u32,
    lru_clock: u64,

    pub fn init(
        target: *DecoderCache,
        gpa: std.mem.Allocator,
        config: DecoderCacheConfig,
    ) !void {
        assert(config.recently_decoded_cap > 0);
        assert(config.recently_decoded_seen_esis_cap > 0);

        var broadcast: TierPool = undefined;
        try broadcast.init(gpa, config.broadcast_tier);
        var validator: TierPool = undefined;
        try validator.init(gpa, config.validator_tier);
        var p2p: TierPool = undefined;
        try p2p.init(gpa, config.p2p_tier);

        const words: usize = @intCast((config.recently_decoded_seen_esis_cap + 63) / 64);
        const recent = try gpa.alloc(RecentlyDecodedSlot, config.recently_decoded_cap);
        const recent_seen = try gpa.alloc(u64, @as(usize, config.recently_decoded_cap) * words);
        for (recent, 0..) |*slot, idx| {
            const start = idx * words;
            slot.* = .{
                .active = false,
                .key = undefined,
                .symbol_len = 0,
                .app_message_len = 0,
                .encoded_symbol_cap = 0,
                .seen_esis = recent_seen[start .. start + words],
                .excess_chunk_count = 0,
                .tainted = false,
                .lru_tick = 0,
            };
        }

        target.* = .{
            .udp_message_max_age_ms = config.udp_message_max_age_ms,
            .broadcast = broadcast,
            .validator = validator,
            .p2p = p2p,
            .recently_decoded = recent,
            .recently_decoded_seen_cap = config.recently_decoded_seen_esis_cap,
            .lru_clock = 0,
        };
    }

    pub fn try_decode(
        self: *DecoderCache,
        chunk: *const packet.ValidatedChunk,
        context: DecodingContext,
        out_decoded: []u8,
    ) TryDecodeError!TryDecodeStatus {
        assert(chunk.app_message_len > 0);
        if (chunk.chunk_id >= raptor.max_triples) return error.InvalidSymbolId;

        const key = CacheKey.from_chunk(chunk);
        if (self.find_recent(&key)) |recent| {
            return try self.handle_recent_hit(recent, chunk);
        }

        const pool = self.tier_pool(classify_tier(chunk, context));
        const slot = if (pool.find(&key)) |existing| blk: {
            try ingest_into_slot(existing, chunk);
            break :blk existing;
        } else blk: {
            const created = try self.admit_new_slot(pool, &key, chunk, context);
            break :blk created orelse return .rejected_by_cache;
        };

        if (!slot.lazy.try_decode()) return .needs_more_symbols;
        assert(slot.lazy.phase == .decoding);
        return try self.complete_decode(pool, slot, chunk, out_decoded);
    }

    pub fn mark_tainted(self: *DecoderCache, chunk: *const packet.ValidatedChunk) void {
        assert(chunk.app_message_len > 0);
        const key = CacheKey.from_chunk(chunk);
        if (self.find_recent(&key)) |recent| {
            recent.tainted = true;
            assert(recent.tainted);
        }
    }

    pub fn pending_count(self: *const DecoderCache, tier: MessageTier) u16 {
        const count: u16 = switch (tier) {
            .broadcast => self.broadcast.active_count,
            .validator => self.validator.active_count,
            .p2p => self.p2p.active_count,
        };
        assert(count <= self.tier_cap(tier));
        assert(self.udp_message_max_age_ms <= std.math.maxInt(u64));
        return count;
    }

    pub fn pending_bytes(self: *const DecoderCache, tier: MessageTier) u64 {
        const bytes: u64 = switch (tier) {
            .broadcast => self.broadcast.used_bytes,
            .validator => self.validator.used_bytes,
            .p2p => self.p2p.used_bytes,
        };
        assert(bytes <= switch (tier) {
            .broadcast => self.broadcast.config.max_total_bytes,
            .validator => self.validator.config.max_total_bytes,
            .p2p => self.p2p.config.max_total_bytes,
        });
        assert(self.recently_decoded.len > 0);
        return bytes;
    }

    fn tier_cap(self: *const DecoderCache, tier: MessageTier) u16 {
        const cap: u16 = switch (tier) {
            .broadcast => self.broadcast.config.slot_cap,
            .validator => self.validator.config.slot_cap,
            .p2p => self.p2p.config.slot_cap,
        };
        assert(cap > 0);
        assert(self.recently_decoded.len > 0);
        return cap;
    }

    fn tier_pool(self: *DecoderCache, tier: MessageTier) *TierPool {
        const pool: *TierPool = switch (tier) {
            .broadcast => &self.broadcast,
            .validator => &self.validator,
            .p2p => &self.p2p,
        };
        assert(pool.config.slot_cap > 0);
        assert(pool.active_count <= pool.config.slot_cap);
        return pool;
    }

    fn admit_new_slot(
        self: *DecoderCache,
        pool: *TierPool,
        key: *const CacheKey,
        chunk: *const packet.ValidatedChunk,
        context: DecodingContext,
    ) TryDecodeError!?*PendingSlot {
        const symbol_len = try validate_canonical_symbol_len(chunk, context);
        const cap = @min(chunk.encoded_symbol_capacity, pool.config.seen_esis_cap);
        if (chunk.chunk_id >= cap) return error.InvalidSymbolId;

        const est_bytes = estimate_decoder_bytes(
            chunk.num_source_symbols,
            cap,
            symbol_len,
        ) orelse return error.CapacityExceeded;
        if (est_bytes > pool.config.slot_arena_bytes) return null;

        if (!pool.make_room(
            &chunk.author,
            est_bytes,
            context.now_unix_ts_ms,
            self.udp_message_max_age_ms,
        )) {
            return null;
        }
        const slot = pool.acquire_free_slot() orelse return null;
        try slot.lazy.start(chunk.num_source_symbols, cap, symbol_len);
        @memset(slot.seen_esis, 0);
        slot.active = true;
        slot.key = key.*;
        slot.author = chunk.author;
        slot.app_message_len = chunk.app_message_len;
        slot.encoded_symbol_cap = cap;
        slot.accounted_bytes = est_bytes;

        ingest_into_slot(slot, chunk) catch |err| {
            slot.clear();
            return err;
        };
        pool.active_count += 1;
        pool.used_bytes += est_bytes;
        assert(pool.active_count <= pool.config.slot_cap);
        assert(pool.used_bytes <= pool.config.max_total_bytes);
        return slot;
    }

    fn complete_decode(
        self: *DecoderCache,
        pool: *TierPool,
        slot: *PendingSlot,
        chunk: *const packet.ValidatedChunk,
        out_decoded: []u8,
    ) TryDecodeError!TryDecodeStatus {
        const padded_len: u32 = @as(u32, slot.lazy.num_source_symbols) * slot.lazy.symbol_len;
        if (out_decoded.len < padded_len) return error.OutputBufferTooSmall;
        const written = slot.lazy.reconstruct(out_decoded[0..padded_len]) orelse {
            return error.UnableToReconstructSourceData;
        };
        assert(written == padded_len);
        assert(chunk.app_message_len <= written);

        self.record_recently_decoded(slot);
        pool.release(slot);
        return .{ .decoded = .{
            .author = chunk.author,
            .app_message = out_decoded[0..chunk.app_message_len],
        } };
    }

    fn find_recent(self: *DecoderCache, key: *const CacheKey) ?*RecentlyDecodedSlot {
        assert(self.recently_decoded.len > 0);
        for (self.recently_decoded) |*slot| {
            if (slot.active and slot.key.eql(key)) {
                self.lru_clock += 1;
                slot.lru_tick = self.lru_clock;
                return slot;
            }
        }
        assert(self.recently_decoded_seen_cap > 0);
        return null;
    }

    fn handle_recent_hit(
        self: *DecoderCache,
        recent: *RecentlyDecodedSlot,
        chunk: *const packet.ValidatedChunk,
    ) TryDecodeError!TryDecodeStatus {
        assert(recent.active);
        if (recent.tainted) return error.MessageTainted;
        try validate_symbol(
            chunk,
            recent.symbol_len,
            recent.app_message_len,
            recent.encoded_symbol_cap,
            recent.seen_esis,
        );
        set_bit(recent.seen_esis, chunk.chunk_id);
        recent.excess_chunk_count +|= 1;
        assert(self.lru_clock > 0);
        return .recently_decoded;
    }

    fn record_recently_decoded(self: *DecoderCache, pending: *const PendingSlot) void {
        assert(pending.active);
        var target: *RecentlyDecodedSlot = &self.recently_decoded[0];
        for (self.recently_decoded) |*slot| {
            if (!slot.active) {
                target = slot;
                break;
            }
            if (slot.lru_tick < target.lru_tick) {
                target = slot;
            }
        }
        self.lru_clock += 1;
        @memset(target.seen_esis, 0);
        const copy_words = @min(target.seen_esis.len, pending.seen_esis.len);
        @memcpy(target.seen_esis[0..copy_words], pending.seen_esis[0..copy_words]);

        target.active = true;
        target.key = pending.key;
        target.symbol_len = pending.lazy.symbol_len;
        target.app_message_len = pending.app_message_len;
        target.encoded_symbol_cap = @min(
            pending.encoded_symbol_cap,
            self.recently_decoded_seen_cap,
        );
        target.excess_chunk_count = 0;
        target.tainted = false;
        target.lru_tick = self.lru_clock;
        assert(target.active);
    }
};

fn classify_tier(chunk: *const packet.ValidatedChunk, context: DecodingContext) MessageTier {
    assert(chunk.app_message_len > 0);
    const tier: MessageTier = if (chunk.broadcast_mode != .unspecified)
        .broadcast
    else if (context.author_is_validator)
        .validator
    else
        .p2p;
    assert(tier == .broadcast or tier == .validator or tier == .p2p);
    return tier;
}

fn validate_canonical_symbol_len(
    chunk: *const packet.ValidatedChunk,
    context: DecodingContext,
) TryDecodeError!u32 {
    const sym_len: u32 = @intCast(chunk.symbol_payload.len);
    assert(sym_len > 0);
    if (chunk.encoding_scheme == .unspecified) return sym_len;

    const canonical: ?u16 = switch (chunk.broadcast_mode) {
        .primary => if (context.validator_set_size) |sz|
            packet.canonical_symbol_len_primary(chunk.app_message_len, sz)
        else
            null,
        .secondary => packet.canonical_symbol_len_secondary(chunk.app_message_len),
        .unspecified => null,
    };
    if (canonical == null or canonical.? != sym_len) {
        return error.NonCanonicalSymbolLength;
    }
    assert(canonical.? == sym_len);
    return sym_len;
}

fn ingest_into_slot(slot: *PendingSlot, chunk: *const packet.ValidatedChunk) TryDecodeError!void {
    assert(slot.active);
    try validate_symbol(
        chunk,
        slot.lazy.symbol_len,
        slot.app_message_len,
        slot.encoded_symbol_cap,
        slot.seen_esis,
    );
    try slot.lazy.receive_symbol(chunk.symbol_payload, chunk.chunk_id);
    set_bit(slot.seen_esis, chunk.chunk_id);
    assert(test_bit(slot.seen_esis, chunk.chunk_id));
}

fn validate_symbol(
    chunk: *const packet.ValidatedChunk,
    expected_symbol_len: u32,
    expected_app_len: u32,
    encoded_symbol_cap: u32,
    seen_esis: []const u64,
) TryDecodeError!void {
    assert(expected_symbol_len > 0);
    if (chunk.symbol_payload.len != expected_symbol_len) return error.InvalidSymbolLength;
    if (chunk.chunk_id >= encoded_symbol_cap or chunk.chunk_id >= raptor.max_triples) {
        return error.InvalidSymbolId;
    }
    if (chunk.app_message_len != expected_app_len) return error.InvalidAppMessageLength;
    if (test_bit(seen_esis, chunk.chunk_id)) return error.DuplicateSymbol;
    assert(chunk.chunk_id < encoded_symbol_cap);
}

fn test_bit(words: []const u64, bit_index: u32) bool {
    const word_idx: usize = @intCast(bit_index >> 6);
    assert(word_idx < words.len);
    const shift: u6 = @intCast(bit_index & 63);
    assert(shift < 64);
    return ((words[word_idx] >> shift) & 1) != 0;
}

fn set_bit(words: []u64, bit_index: u32) void {
    const word_idx: usize = @intCast(bit_index >> 6);
    assert(word_idx < words.len);
    const shift: u6 = @intCast(bit_index & 63);
    words[word_idx] |= (@as(u64, 1) << shift);
    assert(test_bit(words, bit_index));
}

fn map_raptor_error(err: raptor.decoder.Error) TryDecodeError {
    const mapped: TryDecodeError = switch (err) {
        error.InvalidSourceSymbolCount => error.InvalidDecoderParameter,
        error.InvalidSymbolLength => error.InvalidSymbolLength,
        error.InvalidEncodingSymbolId => error.InvalidSymbolId,
        error.CapacityExceeded, error.OutOfMemory => error.CapacityExceeded,
    };
    assert(mapped != error.MessageTainted);
    assert(err != error.InvalidEncodingSymbolId or mapped == error.InvalidSymbolId);
    return mapped;
}

fn make_test_tier_config(
    slot_cap: u16,
    max_bytes_per_author: u64,
    max_total_bytes: u64,
) TierPoolConfig {
    assert(slot_cap > 0);
    assert(max_total_bytes >= max_bytes_per_author);
    return .{
        .slot_cap = slot_cap,
        .min_slots_per_author = 2,
        .max_bytes_per_author = max_bytes_per_author,
        .max_total_bytes = max_total_bytes,
        .slot_arena_bytes = 256 * 1024,
        .staging_symbols_cap = 16,
        .symbol_bytes_max = 1440,
        .seen_esis_cap = 128,
    };
}

fn make_test_author(seed: u8) crypto.KeyPair {
    assert(seed != 0);
    var secret = [_]u8{0} ** 32;
    secret[31] = seed;
    const kp = crypto.KeyPair.from_secret_bytes(&secret) catch unreachable;
    assert(kp.public_key.compressed[0] == 0x02 or kp.public_key.compressed[0] == 0x03);
    return kp;
}

test "lazy decoder defers activation until ceil(K/8), deduplicates ESIs, and tracks taint" {
    const backing = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    var cache: DecoderCache = undefined;
    try cache.init(sa.allocator(), .{
        .udp_message_max_age_ms = 5_000,
        .recently_decoded_cap = 8,
        .recently_decoded_seen_esis_cap = 128,
        .broadcast_tier = make_test_tier_config(4, 512 * 1024, 1024 * 1024),
        .validator_tier = make_test_tier_config(2, 512 * 1024, 1024 * 1024),
        .p2p_tier = make_test_tier_config(2, 512 * 1024, 1024 * 1024),
    });

    var scratch: packet.BuildScratch = undefined;
    try scratch.init(sa.allocator(), .{
        .packet_cap = 64,
        .segment_len_max = packet.v0_max_segment_len,
        .raptor_arena_bytes = 512 * 1024,
        .merkle_depth_cap = 9,
        .group_nodes_cap = 8,
    });
    sa.seal();

    const sender = make_test_author(31);
    const recip = make_test_author(32);
    // 11_000 bytes -> K = 10 symbols -> ceil(10 / 8) = 2 -> first symbol stays .collecting!
    var app_msg: [11_000]u8 = undefined;
    for (&app_msg, 0..) |*b, idx| b.* = @truncate(idx * 3 + 7);

    const builder = packet.MessageBuilder{
        .keypair = &sender,
        .unix_ts_ms = 100_000,
        .v0_segment_len = 1440,
        .v0_merkle_depth = packet.v0_default_depth,
        .v0_redundancy = @import("assigner.zig").Redundancy.from_u8(2),
    };
    const pkt_count = try builder.build_v0_unicast(
        .{ .primary = 1 },
        &recip.public_key,
        &app_msg,
        &scratch,
    );
    try std.testing.expect(pkt_count >= 18);

    const ctx = DecodingContext{
        .now_unix_ts_ms = 100_100,
        .validator_set_size = 4,
        .author_is_validator = true,
    };
    var out_buf: [32 * 1024]u8 = undefined;

    // First chunk stays in `.collecting` phase (lazy activation).
    const p0 = try packet.parse_packet(scratch.packets[0].data);
    const v0 = try packet.validate_packet(&p0, 100_100, 5_000);
    const st0 = try cache.try_decode(&v0, ctx, &out_buf);
    try std.testing.expect(st0 == .needs_more_symbols);
    try std.testing.expectEqual(@as(u16, 1), cache.pending_count(.validator));
    try std.testing.expectEqual(LazyDecoder.Phase.collecting, cache.validator.slots[0].lazy.phase);
    try std.testing.expect(cache.pending_bytes(.validator) > app_msg.len);

    // Duplicate ESI cleanly rejected.
    try std.testing.expectError(error.DuplicateSymbol, cache.try_decode(&v0, ctx, &out_buf));

    // Second chunk triggers LazyDecoder activation into `.decoding`.
    const p1 = try packet.parse_packet(scratch.packets[1].data);
    const v1 = try packet.validate_packet(&p1, 100_100, 5_000);
    _ = try cache.try_decode(&v1, ctx, &out_buf);
    try std.testing.expectEqual(LazyDecoder.Phase.decoding, cache.validator.slots[0].lazy.phase);

    // Feed remaining chunks until decoded.
    var decoded_ok = false;
    var decoded_idx: u32 = 2;
    while (decoded_idx < pkt_count) : (decoded_idx += 1) {
        const pi = try packet.parse_packet(scratch.packets[decoded_idx].data);
        const vi = try packet.validate_packet(&pi, 100_100, 5_000);
        const st = try cache.try_decode(&vi, ctx, &out_buf);
        switch (st) {
            .decoded => |dec| {
                try std.testing.expectEqualSlices(u8, &app_msg, dec.app_message);
                decoded_ok = true;
                break;
            },
            .needs_more_symbols => {},
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expect(decoded_ok);
    try std.testing.expectEqual(@as(u16, 0), cache.pending_count(.validator));

    // Mark tainted and confirm next chunk returns error.MessageTainted.
    cache.mark_tainted(&v0);
    const p_extra = try packet.parse_packet(scratch.packets[decoded_idx + 1].data);
    const v_extra = try packet.validate_packet(&p_extra, 100_100, 5_000);
    try std.testing.expectError(error.MessageTainted, cache.try_decode(&v_extra, ctx, &out_buf));
}

test "DIV-009 expiry uses configured udp_message_max_age_ms and DIV-012 rejects bad ESI" {
    const backing = try std.testing.allocator.alloc(u8, 4 * 1024 * 1024);
    defer std.testing.allocator.free(backing);
    var sa: stdx.StaticAllocator = undefined;
    sa.init(backing);

    // Configure udp_message_max_age_ms = 2000ms (distinct from Rust's hardcoded 10s).
    var cache: DecoderCache = undefined;
    try cache.init(sa.allocator(), .{
        .udp_message_max_age_ms = 2_000,
        .recently_decoded_cap = 4,
        .recently_decoded_seen_esis_cap = 128,
        .broadcast_tier = make_test_tier_config(2, 512 * 1024, 1024 * 1024),
        .validator_tier = make_test_tier_config(1, 512 * 1024, 512 * 1024),
        .p2p_tier = make_test_tier_config(1, 512 * 1024, 512 * 1024),
    });
    sa.seal();

    const sender = make_test_author(33);
    const sym_bytes = [_]u8{0xab} ** 1000;
    var chunk = packet.ValidatedChunk{
        .symbol_payload = &sym_bytes,
        .raw_packet = &sym_bytes,
        .signature_raw = [_]u8{0} ** 65,
        .author = sender.public_key,
        .group_id = .{ .primary = 1 },
        .unix_ts_ms = 50_000,
        .app_message_hash = [_]u8{1} ** 20,
        .merkle_root = [_]u8{2} ** 20,
        .app_message_len = 2000,
        .encoding_scheme = .unspecified,
        .broadcast_mode = .unspecified,
        .recipient_hash = [_]u8{3} ** 20,
        .chunk_id = 0,
        .num_source_symbols = 2,
        .encoded_symbol_capacity = 6,
        .signed_over = .{ .v0 = [_]u8{0} ** (packet.v0_header_bytes + 20) },
    };
    var out_buf: [4096]u8 = undefined;

    // DIV-012: out-of-range ESI >= max_triples cleanly rejected without panic.
    var bad_esi = chunk;
    bad_esi.chunk_id = raptor.max_triples;
    try std.testing.expectError(
        error.InvalidSymbolId,
        cache.try_decode(&bad_esi, .{
            .now_unix_ts_ms = 50_000,
            .validator_set_size = null,
            .author_is_validator = false,
        }, &out_buf),
    );

    // Admit old entry at ts=50_000, then prune at now=52_500 (> 2000ms configured max age).
    _ = try cache.try_decode(&chunk, .{
        .now_unix_ts_ms = 50_100,
        .validator_set_size = null,
        .author_is_validator = false,
    }, &out_buf);
    try std.testing.expectEqual(@as(u16, 1), cache.pending_count(.p2p));

    const pruned = cache.p2p.prune_expired(52_500, cache.udp_message_max_age_ms);
    try std.testing.expectEqual(@as(u16, 1), pruned);
    try std.testing.expectEqual(@as(u16, 0), cache.pending_count(.p2p));
}
