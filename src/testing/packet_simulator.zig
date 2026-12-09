const std = @import("std");
const stdx = @import("stdx");
const assert = stdx.assert;
const maybe = stdx.maybe;
const Prng = stdx.Prng;
const Ratio = stdx.Ratio;

/// Discrete-event network simulator modeled after TigerBeetle's PacketSimulator.
/// Allocates all packet slots upfront at init; performs zero dynamic allocations at runtime.
pub const PacketSimulator = struct {
    pub const nodes_max: u8 = 64;
    pub const packet_bytes_max: u16 = 1500;

    pub const FaultProfile = struct {
        drop_chance: Ratio,
        duplicate_chance: Ratio,
        corrupt_chance: Ratio,
        one_way_delay_ticks_min: u32,
        one_way_delay_ticks_max: u32,
    };

    pub const InitOptions = struct {
        node_count: u8,
        in_flight_max: u32,
        seed: u64,
        faults: FaultProfile,
    };

    pub const SubmitOptions = struct {
        source_node: u8,
        target_node: u8,
        payload: []const u8,
    };

    pub const SubmitStatus = enum(u8) {
        queued,
        dropped_partition,
        dropped_crashed,
        dropped_fault,
        dropped_queue_full,
    };

    pub const Slot = struct {
        occupied: bool,
        source_node: u8,
        target_node: u8,
        payload_len: u16,
        deliver_at_tick: u64,
        payload: [packet_bytes_max]u8,
    };

    pub const DeliveredPacket = struct {
        source_node: u8,
        target_node: u8,
        payload_len: u16,
        payload: [packet_bytes_max]u8,

        pub fn bytes(self: *const DeliveredPacket) []const u8 {
            assert(self.payload_len <= packet_bytes_max);
            const slice = self.payload[0..self.payload_len];
            assert(slice.len == self.payload_len);
            return slice;
        }
    };

    node_count: u8,
    current_tick: u64,
    prng: Prng,
    faults: FaultProfile,
    crashed_mask: u64,
    partition_mask: [nodes_max]u64,
    slots: []Slot,
    in_flight_count: u32,
    submitted_count: u64,
    delivered_count: u64,
    dropped_count: u64,
    duplicated_count: u64,
    corrupted_count: u64,

    pub fn init(
        target: *PacketSimulator,
        allocator: std.mem.Allocator,
        options: InitOptions,
    ) !void {
        assert(options.node_count > 0);
        assert(options.node_count <= nodes_max);
        assert(options.in_flight_max > 0);
        assert(options.faults.one_way_delay_ticks_min <= options.faults.one_way_delay_ticks_max);

        const slots = try allocator.alloc(Slot, options.in_flight_max);
        for (slots) |*slot| {
            slot.occupied = false;
            slot.source_node = 0;
            slot.target_node = 0;
            slot.payload_len = 0;
            slot.deliver_at_tick = 0;
            @memset(&slot.payload, 0);
        }

        target.* = .{
            .node_count = options.node_count,
            .current_tick = 0,
            .prng = Prng.from_seed(options.seed),
            .faults = options.faults,
            .crashed_mask = 0,
            .partition_mask = [_]u64{0} ** nodes_max,
            .slots = slots,
            .in_flight_count = 0,
            .submitted_count = 0,
            .delivered_count = 0,
            .dropped_count = 0,
            .duplicated_count = 0,
            .corrupted_count = 0,
        };
        assert(target.in_flight_count == 0);
    }

    pub fn set_crashed(self: *PacketSimulator, node: u8, crashed: bool) void {
        assert(node < self.node_count);
        const bit: u64 = @as(u64, 1) << @intCast(node);
        if (crashed) {
            self.crashed_mask |= bit;
        } else {
            self.crashed_mask &= ~bit;
        }
        assert(self.is_crashed(node) == crashed);
    }

    pub fn is_crashed(self: *const PacketSimulator, node: u8) bool {
        assert(node < self.node_count);
        const bit: u64 = @as(u64, 1) << @intCast(node);
        const crashed = (self.crashed_mask & bit) != 0;
        assert(bit != 0);
        return crashed;
    }

    pub fn set_link_partitioned(
        self: *PacketSimulator,
        source_node: u8,
        target_node: u8,
        partitioned: bool,
    ) void {
        assert(source_node < self.node_count);
        assert(target_node < self.node_count);
        const bit: u64 = @as(u64, 1) << @intCast(target_node);
        if (partitioned) {
            self.partition_mask[source_node] |= bit;
        } else {
            self.partition_mask[source_node] &= ~bit;
        }
        assert(self.is_link_partitioned(source_node, target_node) == partitioned);
    }

    pub fn is_link_partitioned(
        self: *const PacketSimulator,
        source_node: u8,
        target_node: u8,
    ) bool {
        assert(source_node < self.node_count);
        assert(target_node < self.node_count);
        const bit: u64 = @as(u64, 1) << @intCast(target_node);
        return (self.partition_mask[source_node] & bit) != 0;
    }

    pub fn submit(self: *PacketSimulator, options: SubmitOptions) SubmitStatus {
        assert(options.source_node < self.node_count);
        assert(options.target_node < self.node_count);
        assert(options.payload.len <= packet_bytes_max);

        self.submitted_count += 1;

        if (self.is_crashed(options.source_node) or self.is_crashed(options.target_node)) {
            self.dropped_count += 1;
            return .dropped_crashed;
        }
        if (self.is_link_partitioned(options.source_node, options.target_node)) {
            self.dropped_count += 1;
            return .dropped_partition;
        }
        if (self.prng.chance(self.faults.drop_chance)) {
            self.dropped_count += 1;
            return .dropped_fault;
        }
        if (!self.enqueue_copy(options)) {
            self.dropped_count += 1;
            return .dropped_queue_full;
        }
        if (self.prng.chance(self.faults.duplicate_chance)) {
            if (self.enqueue_copy(options)) {
                self.duplicated_count += 1;
            }
        }
        return .queued;
    }

    pub fn advance_and_deliver(
        self: *PacketSimulator,
        out_buffer: []DeliveredPacket,
    ) u32 {
        assert(out_buffer.len > 0);
        self.current_tick += 1;

        var delivered_now: u32 = 0;
        const limit: u32 = @intCast(out_buffer.len);

        for (self.slots) |*slot| {
            if (delivered_now >= limit) break;
            if (!slot.occupied) continue;
            if (slot.deliver_at_tick > self.current_tick) continue;

            slot.occupied = false;
            assert(self.in_flight_count > 0);
            self.in_flight_count -= 1;

            if (self.is_crashed(slot.target_node) or
                self.is_link_partitioned(slot.source_node, slot.target_node))
            {
                self.dropped_count += 1;
                continue;
            }

            out_buffer[delivered_now] = .{
                .source_node = slot.source_node,
                .target_node = slot.target_node,
                .payload_len = slot.payload_len,
                .payload = slot.payload,
            };
            delivered_now += 1;
            self.delivered_count += 1;
        }

        assert(delivered_now <= limit);
        return delivered_now;
    }

    fn enqueue_copy(self: *PacketSimulator, options: SubmitOptions) bool {
        assert(options.payload.len <= packet_bytes_max);
        assert(self.in_flight_count <= self.slots.len);

        for (self.slots) |*slot| {
            if (slot.occupied) continue;

            const delay = self.prng.range_inclusive(
                u32,
                self.faults.one_way_delay_ticks_min,
                self.faults.one_way_delay_ticks_max,
            );
            slot.occupied = true;
            slot.source_node = options.source_node;
            slot.target_node = options.target_node;
            slot.payload_len = @intCast(options.payload.len);
            slot.deliver_at_tick = self.current_tick + delay;
            @memcpy(slot.payload[0..options.payload.len], options.payload);

            if (options.payload.len > 0 and self.prng.chance(self.faults.corrupt_chance)) {
                const byte_index: u16 = self.prng.int_inclusive(
                    u16,
                    @intCast(options.payload.len - 1),
                );
                const bit_index: u3 = self.prng.int(u3);
                slot.payload[byte_index] ^= (@as(u8, 1) << bit_index);
                self.corrupted_count += 1;
            }

            self.in_flight_count += 1;
            return true;
        }
        maybe(self.in_flight_count == self.slots.len);
        return false;
    }
};

test "packet simulator respects asymmetric partitions, crash masks, and sealed static memory" {
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);

    var sim: PacketSimulator = undefined;
    try sim.init(static_alloc.allocator(), .{
        .node_count = 4,
        .in_flight_max = 32,
        .seed = 7,
        .faults = .{
            .drop_chance = Ratio.zero(),
            .duplicate_chance = Ratio.zero(),
            .corrupt_chance = Ratio.zero(),
            .one_way_delay_ticks_min = 1,
            .one_way_delay_ticks_max = 1,
        },
    });
    static_alloc.seal();

    sim.set_link_partitioned(0, 1, true);
    try std.testing.expectEqual(
        PacketSimulator.SubmitStatus.dropped_partition,
        sim.submit(.{ .source_node = 0, .target_node = 1, .payload = "blocked" }),
    );
    try std.testing.expectEqual(
        PacketSimulator.SubmitStatus.queued,
        sim.submit(.{ .source_node = 1, .target_node = 0, .payload = "allowed" }),
    );

    sim.set_crashed(2, true);
    try std.testing.expectEqual(
        PacketSimulator.SubmitStatus.dropped_crashed,
        sim.submit(.{ .source_node = 0, .target_node = 2, .payload = "crashed" }),
    );

    var delivered: [8]PacketSimulator.DeliveredPacket = undefined;
    const count = sim.advance_and_deliver(&delivered);
    try std.testing.expectEqual(@as(u32, 1), count);
    try std.testing.expectEqualStrings("allowed", delivered[0].bytes());
}
