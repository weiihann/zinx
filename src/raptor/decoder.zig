const std = @import("std");
const stdx = @import("stdx");
const bitset = @import("bitset.zig");
const encoder_mod = @import("encoder.zig");
const parameters = @import("parameters.zig");
const weight_heap = @import("weight_heap.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;
const BufferWeightMap = weight_heap.BufferWeightMap;
const CodeParameters = parameters.CodeParameters;

pub const inactivation_threshold_multiplier: u32 = 384;
pub const inactivation_threshold_shift: u5 = 8;

pub const Error = error{
    InvalidSourceSymbolCount,
    InvalidSymbolLength,
    InvalidEncodingSymbolId,
    CapacityExceeded,
    OutOfMemory,
};

pub const InitOptions = struct {
    num_source_symbols: u32,
    encoded_symbol_capacity: u32,
    symbol_len: u32,
};

pub const BufferState = enum(u8) {
    active,
    usable,
    used,
    inactivated,
    redundant,
};

pub const SymbolState = enum(u8) {
    active,
    inactivated,
    used,
};

const BufferMeta = struct {
    active_used_weight: u16,
    total_weight: u16,
    used: bool,

    fn state(self: BufferMeta) BufferState {
        assert(!self.used or self.active_used_weight == 1);
        assert(self.active_used_weight <= self.total_weight);
        if (self.active_used_weight > 1) return .active;
        if (self.active_used_weight == 1 and !self.used) return .usable;
        if (self.active_used_weight == 1 and self.used) return .used;
        if (self.total_weight > 0) return .inactivated;
        return .redundant;
    }

    fn is_paired(self: BufferMeta) bool {
        assert(!self.used or self.active_used_weight == 1);
        assert(self.active_used_weight <= self.total_weight);
        return self.used and self.active_used_weight == 1 and self.total_weight == 1;
    }
};

const SymbolMeta = struct {
    state: SymbolState,
    used_buffer_index: u16,
};

comptime {
    comptime_assert(@sizeOf(BufferMeta) <= 8);
    comptime_assert(@sizeOf(SymbolMeta) <= 4);
}

/// Static-memory non-systematic RFC 5053 R10 decoder (peeling + inactivation + GF(2) Gauss).
/// Allocates all buffers, bitsets, heaps, and scratch space at `init`; zero allocations after.
pub const ManagedDecoder = struct {
    params: CodeParameters,
    symbol_len: u32,
    encoded_symbol_capacity: u16,
    max_buffers: u16,
    buffer_count: u16,
    row_words: u16,
    col_words: u16,
    num_redundant_buffers: u16,
    num_source_symbols_paired: u16,
    buffers: []BufferMeta,
    symbols: []SymbolMeta,
    row_bits: []u64,
    col_bits: []u64,
    active_symbol_bits: []u64,
    payload_data: []u8,
    buffers_active_usable: BufferWeightMap,
    buffers_inactivated: BufferWeightMap,
    scratch_rows: []u16,
    scratch_mask: []u64,

    pub fn init(
        target: *ManagedDecoder,
        gpa: std.mem.Allocator,
        options: InitOptions,
    ) Error!void {
        assert(@intFromPtr(target) != 0);
        if (options.symbol_len == 0) return error.InvalidSymbolLength;

        const params = try CodeParameters.init(options.num_source_symbols);
        const temp_buffers: u32 = params.num_redundant_intermediate_symbols();
        const max_buffers_u32 = std.math.add(
            u32,
            temp_buffers,
            options.encoded_symbol_capacity,
        ) catch {
            return error.CapacityExceeded;
        };
        if (max_buffers_u32 > std.math.maxInt(u16)) return error.CapacityExceeded;

        // Ensure reconstructed source length fits in `u32` for `reconstruct_source_data`.
        _ = std.math.mul(u32, params.num_source_symbols, options.symbol_len) catch {
            return error.CapacityExceeded;
        };

        const max_buffers: u16 = @intCast(max_buffers_u32);
        const row_words = bitset.words_for_bits(params.num_intermediate_symbols);
        const col_words = bitset.words_for_bits(max_buffers);

        const payload_bytes_u64 = std.math.mul(u64, max_buffers, options.symbol_len) catch {
            return error.OutOfMemory;
        };
        const payload_bytes = std.math.cast(usize, payload_bytes_u64) orelse {
            return error.OutOfMemory;
        };

        try allocate_storage(
            target,
            gpa,
            params,
            options,
            max_buffers,
            row_words,
            col_words,
            payload_bytes,
        );
        target.init_precode_constraints();
        assert(target.buffer_count == params.num_redundant_intermediate_symbols());
    }

    pub fn num_source_symbols(self: *const ManagedDecoder) u16 {
        assert(self.params.num_source_symbols >= parameters.source_symbols_min);
        assert(self.params.num_source_symbols <= parameters.source_symbols_max);
        return self.params.num_source_symbols;
    }

    pub fn symbol_length(self: *const ManagedDecoder) u32 {
        assert(self.symbol_len > 0);
        assert(self.max_buffers >= self.params.num_redundant_intermediate_symbols());
        return self.symbol_len;
    }

    pub fn num_encoded_symbols_received(self: *const ManagedDecoder) u16 {
        const temp = self.params.num_redundant_intermediate_symbols();
        assert(self.buffer_count >= temp);
        assert(self.buffer_count <= self.max_buffers);
        return self.buffer_count - temp;
    }

    pub fn decoding_done(self: *const ManagedDecoder) bool {
        assert(self.num_source_symbols_paired <= self.params.num_source_symbols);
        assert(self.buffer_count <= self.max_buffers);
        return self.num_source_symbols_paired == self.params.num_source_symbols;
    }

    pub fn inactivation_symbol_threshold(self: *const ManagedDecoder) u32 {
        const k: u32 = self.params.num_source_symbols;
        const threshold = (inactivation_threshold_multiplier * k) >> inactivation_threshold_shift;
        assert(threshold >= k);
        assert(threshold <= 2 * k);
        return threshold;
    }

    /// Ingest a received encoded symbol with strict boundary checks (`DIV-012`).
    pub fn received_encoded_symbol(
        self: *ManagedDecoder,
        data: []const u8,
        encoding_symbol_id: u32,
    ) Error!void {
        if (data.len != self.symbol_len) return error.InvalidSymbolLength;
        if (self.buffer_count >= self.max_buffers) return error.CapacityExceeded;

        const seq = try self.params.lt_sequence(encoding_symbol_id);
        assert(seq.len >= 1);
        assert(seq.len <= parameters.max_degree);

        const buf_idx = self.buffer_count;
        @memcpy(self.payload_slice_mut(buf_idx), data);

        const row = self.row_bits_mut(buf_idx);
        @memset(row, 0);
        self.buffers[buf_idx] = .{ .active_used_weight = 0, .total_weight = 0, .used = false };

        var used_bufs: [parameters.max_degree]u16 = undefined;
        var used_count: u8 = 0;

        for (seq.slice()) |sym_id| {
            bitset.set_bit(row, sym_id);
            self.buffers[buf_idx].total_weight += 1;
            const sym = self.symbols[sym_id];
            if (sym.state != .inactivated) {
                self.buffers[buf_idx].active_used_weight += 1;
            }
            if (sym.state == .used) {
                used_bufs[used_count] = sym.used_buffer_index;
                used_count += 1;
            }
        }

        self.reduce_new_buffer_by_used(buf_idx, used_bufs[0..used_count]);
        self.register_new_buffer(buf_idx);
    }

    /// Run peeling, reactivation, inactivation, and GF(2) Gaussian elimination.
    pub fn try_decode(self: *ManagedDecoder) bool {
        assert(self.buffer_count <= self.max_buffers);
        assert(self.num_redundant_buffers <= self.buffer_count);
        return self.try_decode_with_threshold(self.inactivation_symbol_threshold());
    }

    /// Run decoding using an explicit inactivation threshold (`threshold >= K`).
    pub fn try_decode_with_threshold(
        self: *ManagedDecoder,
        inactivation_threshold: u32,
    ) bool {
        assert(inactivation_threshold >= self.params.num_source_symbols);
        assert(self.num_redundant_buffers <= self.buffer_count);

        const Step = enum(u8) {
            reactivate,
            peel,
            maybe_gaussian,
            inactivate,
            done,
        };

        const usable: u32 = self.buffer_count - self.num_redundant_buffers;
        const try_harder = usable >= inactivation_threshold;
        const iterations_max: u32 = 4 * @as(u32, self.params.num_intermediate_symbols) + 16;

        var step: Step = .reactivate;
        var iter: u32 = 0;
        while (!self.decoding_done() and step != .done and iter < iterations_max) : (iter += 1) {
            step = switch (step) {
                .reactivate => blk: {
                    _ = self.try_reactivate_symbols();
                    break :blk .peel;
                },
                .peel => if (self.try_peel()) .reactivate else .maybe_gaussian,
                .maybe_gaussian => if (!try_harder)
                    .done
                else if (self.try_inactive_gaussian())
                    .reactivate
                else
                    .inactivate,
                .inactivate => if (!try_harder)
                    .done
                else if (self.try_inactivate_one_symbol())
                    .reactivate
                else
                    .done,
                .done => unreachable,
            };
        }
        assert(iter < iterations_max);
        return self.decoding_done();
    }

    /// Copy all `K * symbol_len` reconstructed source bytes into `out` and return bytes written.
    pub fn reconstruct_source_data(self: *const ManagedDecoder, out: []u8) ?u32 {
        assert(self.num_source_symbols_paired <= self.params.num_source_symbols);
        if (!self.decoding_done()) return null;

        const k: u32 = self.params.num_source_symbols;
        const total_bytes: u32 = k * self.symbol_len;
        if (out.len < total_bytes) return null;

        const sym_len: usize = @intCast(self.symbol_len);
        var sym_idx: u16 = 0;
        while (sym_idx < self.params.num_source_symbols) : (sym_idx += 1) {
            const buf_idx = self.source_symbol_to_buffer_index(sym_idx) orelse return null;
            const offset: usize = @as(usize, sym_idx) * sym_len;
            @memcpy(out[offset .. offset + sym_len], self.payload_slice_const(buf_idx));
        }

        assert(total_bytes == k * self.symbol_len);
        return total_bytes;
    }

    /// Full zero-allocation invariant verifier covering bitset symmetry, states, and heaps.
    pub fn check(self: *const ManagedDecoder) void {
        assert(self.buffer_count <= self.max_buffers);
        assert(self.num_source_symbols_paired <= self.params.num_source_symbols);
        self.check_bitset_symmetry();
        self.check_buffers_and_symbols();
        self.check_heaps_and_counts();
    }

    fn allocate_storage(
        target: *ManagedDecoder,
        gpa: std.mem.Allocator,
        params: CodeParameters,
        options: InitOptions,
        max_buffers: u16,
        row_words: u16,
        col_words: u16,
        payload_bytes: usize,
    ) Error!void {
        assert(max_buffers > 0);
        assert(row_words > 0);
        assert(col_words > 0);

        const l_usize: usize = params.num_intermediate_symbols;
        const max_buf_usize: usize = max_buffers;
        const row_bits_len: usize = max_buf_usize * @as(usize, row_words);
        const col_bits_len: usize = l_usize * @as(usize, col_words);

        const buffers = try gpa.alloc(BufferMeta, max_buf_usize);
        const symbols = try gpa.alloc(SymbolMeta, l_usize);
        const row_bits = try gpa.alloc(u64, row_bits_len);
        const col_bits = try gpa.alloc(u64, col_bits_len);
        const active_symbol_bits = try gpa.alloc(u64, row_words);
        const payload_data = try gpa.alloc(u8, payload_bytes);
        const scratch_rows = try gpa.alloc(u16, max_buf_usize);
        const scratch_mask = try gpa.alloc(u64, row_words);

        @memset(row_bits, 0);
        @memset(col_bits, 0);
        @memset(active_symbol_bits, 0);
        @memset(payload_data, 0);
        @memset(scratch_rows, 0);
        @memset(scratch_mask, 0);

        for (buffers) |*buf| {
            buf.* = .{ .active_used_weight = 0, .total_weight = 0, .used = false };
        }
        for (symbols, 0..) |*sym, idx| {
            sym.* = .{ .state = .active, .used_buffer_index = 0 };
            bitset.set_bit(active_symbol_bits, @intCast(idx));
        }

        target.* = .{
            .params = params,
            .symbol_len = options.symbol_len,
            .encoded_symbol_capacity = @intCast(options.encoded_symbol_capacity),
            .max_buffers = max_buffers,
            .buffer_count = params.num_redundant_intermediate_symbols(),
            .row_words = row_words,
            .col_words = col_words,
            .num_redundant_buffers = 0,
            .num_source_symbols_paired = 0,
            .buffers = buffers,
            .symbols = symbols,
            .row_bits = row_bits,
            .col_bits = col_bits,
            .active_symbol_bits = active_symbol_bits,
            .payload_data = payload_data,
            .buffers_active_usable = undefined,
            .buffers_inactivated = undefined,
            .scratch_rows = scratch_rows,
            .scratch_mask = scratch_mask,
        };

        try target.buffers_active_usable.init(gpa, max_buffers);
        try target.buffers_inactivated.init(gpa, max_buffers);
    }

    fn init_precode_constraints(self: *ManagedDecoder) void {
        const k = self.params.num_source_symbols;
        const s = self.params.num_ldpc_symbols;
        const h = self.params.num_half_symbols;
        const temp_count = self.params.num_redundant_intermediate_symbols();
        assert(self.buffer_count == temp_count);

        self.params.g_ldpc(self, add_ldpc_constraint);

        var i: u16 = 0;
        while (i < s) : (i += 1) {
            self.add_initial_entry(i, k + i);
        }

        self.params.g_half(self, add_half_constraint);

        var j: u16 = 0;
        while (j < h) : (j += 1) {
            self.add_initial_entry(s + j, k + s + j);
        }

        var buf_idx: u16 = 0;
        while (buf_idx < temp_count) : (buf_idx += 1) {
            const weight = self.buffers[buf_idx].active_used_weight;
            assert(weight > 0);
            self.buffers_active_usable.insert(buf_idx, weight);
        }
    }

    fn add_ldpc_constraint(self: *ManagedDecoder, ldpc_row: u16, sym_id: u16) void {
        assert(ldpc_row < self.params.num_ldpc_symbols);
        assert(sym_id < self.params.num_source_symbols);
        self.add_initial_entry(ldpc_row, sym_id);
    }

    fn add_half_constraint(self: *ManagedDecoder, half_row: u16, sym_id: u16) void {
        assert(half_row < self.params.num_half_symbols);
        assert(sym_id < self.params.num_source_symbols + self.params.num_ldpc_symbols);
        self.add_initial_entry(self.params.num_ldpc_symbols + half_row, sym_id);
    }

    fn add_initial_entry(self: *ManagedDecoder, buf_idx: u16, sym_id: u16) void {
        assert(buf_idx < self.buffer_count);
        assert(sym_id < self.params.num_intermediate_symbols);
        assert(!bitset.test_bit(self.row_bits_const(buf_idx), sym_id));

        bitset.set_bit(self.row_bits_mut(buf_idx), sym_id);
        bitset.set_bit(self.col_bits_mut(sym_id), buf_idx);
        self.buffers[buf_idx].active_used_weight += 1;
        self.buffers[buf_idx].total_weight += 1;
    }

    fn reduce_new_buffer_by_used(
        self: *ManagedDecoder,
        buf_idx: u16,
        used_bufs: []const u16,
    ) void {
        assert(buf_idx == self.buffer_count);
        assert(used_bufs.len <= parameters.max_degree);

        for (used_bufs) |used_buf| {
            assert(used_buf < self.buffer_count);
            assert(self.buffers[used_buf].state() == .used);

            const dst_row = self.row_bits_mut(buf_idx);
            const src_row = self.row_bits_const(used_buf);
            var weight: u32 = 0;
            var w: u16 = 0;
            while (w < self.row_words) : (w += 1) {
                dst_row[w] ^= src_row[w];
                weight += @popCount(dst_row[w]);
            }
            self.buffers[buf_idx].total_weight = @intCast(weight);
            self.buffers[buf_idx].active_used_weight -= 1;
            self.xor_payload(buf_idx, used_buf);
        }
    }

    fn register_new_buffer(self: *ManagedDecoder, buf_idx: u16) void {
        assert(buf_idx == self.buffer_count);

        const row = self.row_bits_const(buf_idx);
        var w: u16 = 0;
        while (w < self.row_words) : (w += 1) {
            var word = row[w];
            while (word != 0) {
                const sym_id: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                assert(self.symbols[sym_id].state != .used);
                bitset.set_bit(self.col_bits_mut(sym_id), buf_idx);
            }
        }

        self.buffer_count += 1;
        const meta = self.buffers[buf_idx];
        assert(meta.active_used_weight <= meta.total_weight);

        if (meta.active_used_weight > 0) {
            self.buffers_active_usable.insert(buf_idx, meta.active_used_weight);
        } else if (meta.total_weight > 0) {
            self.buffers_inactivated.insert(buf_idx, meta.total_weight);
        } else {
            self.num_redundant_buffers += 1;
        }
    }

    fn try_peel(self: *ManagedDecoder) bool {
        assert(self.buffer_count <= self.max_buffers);
        const l_limit: u16 = self.params.num_intermediate_symbols;
        var made_progress = false;
        var steps: u16 = 0;

        while (steps < l_limit) : (steps += 1) {
            if (self.decoding_done()) break;
            const entry = self.buffers_active_usable.peek_min() orelse break;
            if (entry.weight != 1) break;

            const reducing_buf = entry.buffer_index;
            const removed_weight = self.buffers_active_usable.remove(reducing_buf);
            assert(removed_weight == 1);

            const sym_id = bitset.first_set_bit_and(
                self.row_bits_const(reducing_buf),
                self.active_symbol_bits,
            ).?;
            assert(self.symbols[sym_id].state == .active);

            self.buffers[reducing_buf].used = true;
            self.symbols[sym_id] = .{ .state = .used, .used_buffer_index = reducing_buf };
            bitset.clear_bit(self.active_symbol_bits, sym_id);

            self.peel_eliminate_reducees(reducing_buf, sym_id);

            if (self.buffers[reducing_buf].total_weight == 1 and
                sym_id < self.params.num_source_symbols)
            {
                self.num_source_symbols_paired += 1;
            }
            made_progress = true;
        }
        return made_progress;
    }

    fn peel_eliminate_reducees(self: *ManagedDecoder, reducing_buf: u16, sym_id: u16) void {
        assert(reducing_buf < self.buffer_count);
        assert(sym_id < self.params.num_intermediate_symbols);

        const active_words = bitset.words_for_bits(self.buffer_count);
        var w: u16 = 0;
        while (w < active_words) : (w += 1) {
            var word = self.col_bits_const(sym_id)[w];
            while (word != 0) {
                const reducee_buf: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                if (reducee_buf == reducing_buf) continue;

                self.buffer_peel_xor_eq(reducee_buf, reducing_buf, sym_id);
                self.decrement_buffer_weight(reducee_buf);
                self.xor_payload(reducee_buf, reducing_buf);
            }
        }

        const col = self.col_bits_mut(sym_id);
        @memset(col, 0);
        bitset.set_bit(col, reducing_buf);
    }

    fn buffer_peel_xor_eq(
        self: *ManagedDecoder,
        reducee_buf: u16,
        reducing_buf: u16,
        pivoted_sym: u16,
    ) void {
        assert(reducee_buf != reducing_buf);
        const reducee_state = self.buffers[reducee_buf].state();
        assert(reducee_state == .active or reducee_state == .usable);
        assert(self.buffers[reducing_buf].state() == .used);

        const dst_row = self.row_bits_mut(reducee_buf);
        const src_row = self.row_bits_const(reducing_buf);

        var w: u16 = 0;
        while (w < self.row_words) : (w += 1) {
            var word = src_row[w];
            while (word != 0) {
                const sym_id: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                if (sym_id == pivoted_sym) {
                    assert(bitset.test_bit(dst_row, sym_id));
                    bitset.clear_bit(dst_row, sym_id);
                    self.buffers[reducee_buf].total_weight -= 1;
                } else {
                    assert(self.symbols[sym_id].state == .inactivated);
                    if (bitset.toggle_bit(dst_row, sym_id)) {
                        self.buffers[reducee_buf].total_weight += 1;
                        bitset.set_bit(self.col_bits_mut(sym_id), reducee_buf);
                    } else {
                        self.buffers[reducee_buf].total_weight -= 1;
                        bitset.clear_bit(self.col_bits_mut(sym_id), reducee_buf);
                    }
                }
            }
        }
    }

    fn try_inactivate_one_symbol(self: *ManagedDecoder) bool {
        const entry = self.buffers_active_usable.peek_min() orelse return false;
        if (entry.weight <= 1) return false;

        const sym_id = bitset.first_set_bit_and(
            self.row_bits_const(entry.buffer_index),
            self.active_symbol_bits,
        ).?;
        assert(self.symbols[sym_id].state == .active);

        self.symbols[sym_id].state = .inactivated;
        bitset.clear_bit(self.active_symbol_bits, sym_id);
        assert(!bitset.test_bit(self.active_symbol_bits, sym_id));

        const active_words = bitset.words_for_bits(self.buffer_count);
        var w: u16 = 0;
        while (w < active_words) : (w += 1) {
            var word = self.col_bits_const(sym_id)[w];
            while (word != 0) {
                const buf_idx: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                self.decrement_buffer_weight(buf_idx);
            }
        }
        return true;
    }

    fn try_inactive_gaussian(self: *ManagedDecoder) bool {
        if (self.buffers_inactivated.is_empty()) return false;
        const first = self.buffers_inactivated.peek_min().?;
        if (first.weight == 1) return true;

        const nrows = self.buffers_inactivated.copy_buffers_into(self.scratch_rows);
        assert(nrows > 0);

        @memset(self.scratch_mask, 0);
        var r: u16 = 0;
        while (r < nrows) : (r += 1) {
            bitset.or_words(self.scratch_mask, self.row_bits_const(self.scratch_rows[r]));
        }
        const ncols = bitset.popcount_words(self.scratch_mask);
        assert(ncols > 0);
        if (nrows < ncols) return false;

        var step: u16 = 0;
        while (step < ncols) : (step += 1) {
            const pivot_pos = self.find_min_weight_row(step, nrows) orelse break;
            if (pivot_pos != step) {
                const tmp = self.scratch_rows[step];
                self.scratch_rows[step] = self.scratch_rows[pivot_pos];
                self.scratch_rows[pivot_pos] = tmp;
            }
            self.gaussian_eliminate_pivot(step, nrows);
        }

        self.refresh_inactivated_weights(nrows);
        if (self.buffers_inactivated.peek_min()) |min_after| {
            return min_after.weight == 1;
        }
        return false;
    }

    fn find_min_weight_row(self: *const ManagedDecoder, start: u16, nrows: u16) ?u16 {
        assert(start <= nrows);
        assert(nrows <= self.max_buffers);

        var best_pos: ?u16 = null;
        var best_weight: u16 = std.math.maxInt(u16);
        var pos: u16 = start;
        while (pos < nrows) : (pos += 1) {
            const weight = self.buffers[self.scratch_rows[pos]].total_weight;
            if (weight > 0 and weight < best_weight) {
                best_weight = weight;
                best_pos = pos;
            }
        }
        return best_pos;
    }

    fn gaussian_eliminate_pivot(self: *ManagedDecoder, step: u16, nrows: u16) void {
        assert(step < nrows);
        const pivot_buf = self.scratch_rows[step];
        const pivot_col = bitset.first_set_bit(self.row_bits_const(pivot_buf)).?;
        assert(self.symbols[pivot_col].state == .inactivated);

        var pos: u16 = 0;
        while (pos < nrows) : (pos += 1) {
            if (pos == step) continue;
            const target_buf = self.scratch_rows[pos];
            if (bitset.test_bit(self.row_bits_const(target_buf), pivot_col)) {
                self.buffer_inactivated_xor_eq(target_buf, pivot_buf);
                self.xor_payload(target_buf, pivot_buf);
            }
        }
    }

    fn buffer_inactivated_xor_eq(self: *ManagedDecoder, target_buf: u16, pivot_buf: u16) void {
        assert(target_buf != pivot_buf);
        assert(self.buffers[target_buf].state() == .inactivated);
        assert(self.buffers[pivot_buf].state() == .inactivated);

        const dst_row = self.row_bits_mut(target_buf);
        const src_row = self.row_bits_const(pivot_buf);

        var w: u16 = 0;
        while (w < self.row_words) : (w += 1) {
            var word = src_row[w];
            while (word != 0) {
                const sym_id: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                assert(self.symbols[sym_id].state == .inactivated);
                if (bitset.toggle_bit(dst_row, sym_id)) {
                    self.buffers[target_buf].total_weight += 1;
                    bitset.set_bit(self.col_bits_mut(sym_id), target_buf);
                } else {
                    self.buffers[target_buf].total_weight -= 1;
                    bitset.clear_bit(self.col_bits_mut(sym_id), target_buf);
                }
            }
        }
    }

    fn refresh_inactivated_weights(self: *ManagedDecoder, nrows: u16) void {
        assert(nrows <= self.max_buffers);
        var pos: u16 = 0;
        while (pos < nrows) : (pos += 1) {
            const buf_idx = self.scratch_rows[pos];
            const weight = self.buffers[buf_idx].total_weight;
            if (weight > 0) {
                self.buffers_inactivated.update(buf_idx, weight);
            } else {
                const prev = self.buffers_inactivated.remove(buf_idx);
                assert(prev > 0);
                self.num_redundant_buffers += 1;
            }
        }
    }

    fn try_reactivate_symbols(self: *ManagedDecoder) bool {
        assert(self.buffer_count <= self.max_buffers);
        const l_limit: u16 = self.params.num_intermediate_symbols;
        var made_progress = false;
        var steps: u16 = 0;

        while (steps < l_limit) : (steps += 1) {
            if (self.decoding_done()) break;
            const entry = self.buffers_inactivated.peek_min() orelse break;
            if (entry.weight != 1) break;

            const reducing_buf = entry.buffer_index;
            const removed = self.buffers_inactivated.remove(reducing_buf);
            assert(removed == 1);

            const sym_id = bitset.first_set_bit(self.row_bits_const(reducing_buf)).?;
            assert(self.symbols[sym_id].state == .inactivated);

            self.buffers[reducing_buf].active_used_weight = 1;
            self.buffers[reducing_buf].used = true;
            self.symbols[sym_id] = .{ .state = .used, .used_buffer_index = reducing_buf };

            self.reactivate_eliminate_reducees(reducing_buf, sym_id);

            if (sym_id < self.params.num_source_symbols) {
                self.num_source_symbols_paired += 1;
            }
            made_progress = true;
        }
        return made_progress;
    }

    fn reactivate_eliminate_reducees(self: *ManagedDecoder, reducing_buf: u16, sym_id: u16) void {
        assert(reducing_buf < self.buffer_count);
        assert(sym_id < self.params.num_intermediate_symbols);

        const active_words = bitset.words_for_bits(self.buffer_count);
        var w: u16 = 0;
        while (w < active_words) : (w += 1) {
            var word = self.col_bits_const(sym_id)[w];
            while (word != 0) {
                const reducee_buf: u16 = (w << 6) + @as(u16, @ctz(word));
                word &= word - 1;
                if (reducee_buf == reducing_buf) continue;

                const dst_row = self.row_bits_mut(reducee_buf);
                assert(bitset.test_bit(dst_row, sym_id));
                bitset.clear_bit(dst_row, sym_id);
                self.buffers[reducee_buf].total_weight -= 1;

                self.update_after_inactivated_removal(reducee_buf);
                self.xor_payload(reducee_buf, reducing_buf);
            }
        }

        const col = self.col_bits_mut(sym_id);
        @memset(col, 0);
        bitset.set_bit(col, reducing_buf);
    }

    fn update_after_inactivated_removal(self: *ManagedDecoder, reducee_buf: u16) void {
        assert(reducee_buf < self.buffer_count);
        const meta = self.buffers[reducee_buf];

        if (meta.active_used_weight == 0) {
            if (meta.total_weight > 0) {
                self.buffers_inactivated.update(reducee_buf, meta.total_weight);
            } else {
                const prev = self.buffers_inactivated.remove(reducee_buf);
                assert(prev > 0);
                self.num_redundant_buffers += 1;
            }
        }

        if (meta.is_paired()) {
            const paired_sym = bitset.first_set_bit(self.row_bits_const(reducee_buf)).?;
            if (paired_sym < self.params.num_source_symbols) {
                self.num_source_symbols_paired += 1;
            }
        }
    }

    fn decrement_buffer_weight(self: *ManagedDecoder, buf_idx: u16) void {
        assert(buf_idx < self.buffer_count);
        assert(self.buffers[buf_idx].active_used_weight >= 1);

        self.buffers[buf_idx].active_used_weight -= 1;
        const active_w = self.buffers[buf_idx].active_used_weight;

        if (active_w > 0) {
            self.buffers_active_usable.update(buf_idx, active_w);
        } else {
            const prev = self.buffers_active_usable.remove(buf_idx);
            assert(prev == 1);

            const total_w = self.buffers[buf_idx].total_weight;
            if (total_w > 0) {
                self.buffers_inactivated.insert(buf_idx, total_w);
            } else {
                self.num_redundant_buffers += 1;
            }
        }
    }

    fn source_symbol_to_buffer_index(self: *const ManagedDecoder, source_sym: u16) ?u16 {
        assert(source_sym < self.params.num_source_symbols);
        const sym = self.symbols[source_sym];
        if (sym.state != .used) return null;

        const buf_idx = sym.used_buffer_index;
        assert(buf_idx < self.buffer_count);
        if (self.buffers[buf_idx].total_weight != 1) return null;
        assert(self.buffers[buf_idx].is_paired());
        return buf_idx;
    }

    fn row_bits_const(self: *const ManagedDecoder, buf_idx: u16) []const u64 {
        assert(buf_idx < self.max_buffers);
        const start: usize = @as(usize, buf_idx) * @as(usize, self.row_words);
        assert(start + self.row_words <= self.row_bits.len);
        return self.row_bits[start .. start + self.row_words];
    }

    fn row_bits_mut(self: *ManagedDecoder, buf_idx: u16) []u64 {
        assert(buf_idx < self.max_buffers);
        const start: usize = @as(usize, buf_idx) * @as(usize, self.row_words);
        assert(start + self.row_words <= self.row_bits.len);
        return self.row_bits[start .. start + self.row_words];
    }

    fn col_bits_const(self: *const ManagedDecoder, sym_id: u16) []const u64 {
        assert(sym_id < self.params.num_intermediate_symbols);
        const start: usize = @as(usize, sym_id) * @as(usize, self.col_words);
        assert(start + self.col_words <= self.col_bits.len);
        return self.col_bits[start .. start + self.col_words];
    }

    fn col_bits_mut(self: *ManagedDecoder, sym_id: u16) []u64 {
        assert(sym_id < self.params.num_intermediate_symbols);
        const start: usize = @as(usize, sym_id) * @as(usize, self.col_words);
        assert(start + self.col_words <= self.col_bits.len);
        return self.col_bits[start .. start + self.col_words];
    }

    fn payload_slice_const(self: *const ManagedDecoder, buf_idx: u16) []const u8 {
        assert(buf_idx < self.max_buffers);
        const sym_len: usize = @intCast(self.symbol_len);
        const start: usize = @as(usize, buf_idx) * sym_len;
        assert(start + sym_len <= self.payload_data.len);
        return self.payload_data[start .. start + sym_len];
    }

    fn payload_slice_mut(self: *ManagedDecoder, buf_idx: u16) []u8 {
        assert(buf_idx < self.max_buffers);
        const sym_len: usize = @intCast(self.symbol_len);
        const start: usize = @as(usize, buf_idx) * sym_len;
        assert(start + sym_len <= self.payload_data.len);
        return self.payload_data[start .. start + sym_len];
    }

    fn xor_payload(self: *ManagedDecoder, dst_buf: u16, src_buf: u16) void {
        assert(dst_buf != src_buf);
        assert(dst_buf < self.max_buffers);
        assert(src_buf < self.max_buffers);
        const dst = self.payload_slice_mut(dst_buf);
        const src = self.payload_slice_const(src_buf);
        encoder_mod.xor_slice(dst, src);
    }

    fn check_bitset_symmetry(self: *const ManagedDecoder) void {
        const l = self.params.num_intermediate_symbols;
        var b: u16 = 0;
        while (b < self.buffer_count) : (b += 1) {
            const row = self.row_bits_const(b);
            assert(bitset.popcount_words(row) == self.buffers[b].total_weight);
            var s: u16 = 0;
            while (s < l) : (s += 1) {
                const in_row = bitset.test_bit(row, s);
                const in_col = bitset.test_bit(self.col_bits_const(s), b);
                assert(in_row == in_col);
            }
        }
    }

    fn check_buffers_and_symbols(self: *const ManagedDecoder) void {
        const l = self.params.num_intermediate_symbols;
        var s: u16 = 0;
        while (s < l) : (s += 1) {
            const sym = self.symbols[s];
            const is_active_bit = bitset.test_bit(self.active_symbol_bits, s);
            assert(is_active_bit == (sym.state == .active));
            if (sym.state == .used) {
                assert(sym.used_buffer_index < self.buffer_count);
                assert(self.buffers[sym.used_buffer_index].state() == .used);
                assert(bitset.popcount_words(self.col_bits_const(s)) == 1);
                assert(bitset.test_bit(self.col_bits_const(s), sym.used_buffer_index));
            }
        }

        var b: u16 = 0;
        while (b < self.buffer_count) : (b += 1) {
            const row = self.row_bits_const(b);
            var active_used: u16 = 0;
            var used_sym_count: u16 = 0;
            var sym_idx: u16 = 0;
            while (sym_idx < l) : (sym_idx += 1) {
                if (!bitset.test_bit(row, sym_idx)) continue;
                if (self.symbols[sym_idx].state != .inactivated) active_used += 1;
                if (self.symbols[sym_idx].state == .used) used_sym_count += 1;
            }
            assert(active_used == self.buffers[b].active_used_weight);
            if (self.buffers[b].used) {
                assert(active_used == 1);
                assert(used_sym_count == 1);
            } else {
                assert(used_sym_count == 0);
            }
        }
    }

    fn check_heaps_and_counts(self: *const ManagedDecoder) void {
        self.buffers_active_usable.check();
        self.buffers_inactivated.check();

        var redundant_count: u16 = 0;
        var paired_source_count: u16 = 0;
        var active_usable_count: u16 = 0;
        var inactivated_count: u16 = 0;
        var b: u16 = 0;
        while (b < self.buffer_count) : (b += 1) {
            const meta = self.buffers[b];
            const st = meta.state();
            const au_w = self.buffers_active_usable.weight_of(b);
            const in_w = self.buffers_inactivated.weight_of(b);

            if (st == .active or st == .usable) {
                assert(au_w == meta.active_used_weight);
                assert(in_w == 0);
                active_usable_count += 1;
            } else if (st == .inactivated) {
                assert(au_w == 0);
                assert(in_w == meta.total_weight);
                inactivated_count += 1;
            } else {
                assert(au_w == 0);
                assert(in_w == 0);
            }
            if (st == .redundant) redundant_count += 1;
            if (meta.is_paired()) {
                const sym = bitset.first_set_bit(self.row_bits_const(b)).?;
                if (sym < self.params.num_source_symbols) paired_source_count += 1;
            }
        }
        assert(active_usable_count == self.buffers_active_usable.len);
        assert(inactivated_count == self.buffers_inactivated.len);
        assert(redundant_count == self.num_redundant_buffers);
        assert(paired_source_count == self.num_source_symbols_paired);
    }
};
