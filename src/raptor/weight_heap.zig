const std = @import("std");
const stdx = @import("stdx");

const assert = stdx.assert;

pub const Entry = struct {
    buffer_index: u16,
    weight: u16,
};

/// Fixed-capacity indexed binary min-heap mapping buffer indices to non-zero weights.
/// All storage is allocated upfront at `init`; zero dynamic allocations afterward.
pub const BufferWeightMap = struct {
    heap_to_buffer: []u16,
    buffer_to_weight: []u16,
    buffer_to_heap: []u16,
    len: u16,
    capacity: u16,

    const tree_depth_max: u8 = 20;

    pub fn init(
        target: *BufferWeightMap,
        gpa: std.mem.Allocator,
        capacity: u16,
    ) std.mem.Allocator.Error!void {
        assert(@intFromPtr(target) != 0);
        assert(capacity > 0);

        const cap_usize: usize = capacity;
        const heap_to_buffer = try gpa.alloc(u16, cap_usize);
        const buffer_to_weight = try gpa.alloc(u16, cap_usize);
        const buffer_to_heap = try gpa.alloc(u16, cap_usize);

        @memset(heap_to_buffer, 0);
        @memset(buffer_to_weight, 0);
        @memset(buffer_to_heap, 0);

        target.* = .{
            .heap_to_buffer = heap_to_buffer,
            .buffer_to_weight = buffer_to_weight,
            .buffer_to_heap = buffer_to_heap,
            .len = 0,
            .capacity = capacity,
        };

        assert(target.len == 0);
        assert(target.capacity == capacity);
    }

    pub fn is_empty(self: *const BufferWeightMap) bool {
        assert(self.len <= self.capacity);
        assert(self.heap_to_buffer.len == self.capacity);
        return self.len == 0;
    }

    pub fn peek_min(self: *const BufferWeightMap) ?Entry {
        assert(self.len <= self.capacity);
        if (self.len == 0) {
            return null;
        }
        const buf_idx = self.heap_to_buffer[0];
        assert(buf_idx < self.capacity);
        const weight = self.buffer_to_weight[buf_idx];
        assert(weight > 0);
        return .{ .buffer_index = buf_idx, .weight = weight };
    }

    pub fn weight_of(self: *const BufferWeightMap, buffer_index: u16) u16 {
        assert(buffer_index < self.capacity);
        assert(self.buffer_to_weight.len == self.capacity);
        return self.buffer_to_weight[buffer_index];
    }

    pub fn copy_buffers_into(self: *const BufferWeightMap, dst: []u16) u16 {
        assert(self.len <= self.capacity);
        assert(dst.len >= self.len);
        if (self.len > 0) {
            @memcpy(dst[0..self.len], self.heap_to_buffer[0..self.len]);
        }
        return self.len;
    }

    pub fn insert(self: *BufferWeightMap, buffer_index: u16, weight: u16) void {
        assert(buffer_index < self.capacity);
        assert(weight > 0);
        assert(self.len < self.capacity);
        assert(self.buffer_to_weight[buffer_index] == 0);

        const heap_idx = self.len;
        self.len += 1;
        self.heap_to_buffer[heap_idx] = buffer_index;
        self.buffer_to_weight[buffer_index] = weight;
        self.buffer_to_heap[buffer_index] = heap_idx;

        self.pull_up(heap_idx);
    }

    pub fn remove(self: *BufferWeightMap, buffer_index: u16) u16 {
        assert(buffer_index < self.capacity);
        assert(self.len > 0);
        const prev_weight = self.buffer_to_weight[buffer_index];
        assert(prev_weight > 0);

        const heap_idx = self.buffer_to_heap[buffer_index];
        assert(heap_idx < self.len);
        assert(self.heap_to_buffer[heap_idx] == buffer_index);

        const last_idx: u16 = self.len - 1;
        if (heap_idx != last_idx) {
            self.swap_nodes(heap_idx, last_idx);
        }
        self.len -= 1;
        self.buffer_to_weight[buffer_index] = 0;

        if (heap_idx != last_idx) {
            const replacement_weight = self.heap_weight(heap_idx);
            if (replacement_weight < prev_weight) {
                self.pull_up(heap_idx);
            } else if (replacement_weight > prev_weight) {
                self.push_down(heap_idx);
            }
        }

        return prev_weight;
    }

    pub fn update(self: *BufferWeightMap, buffer_index: u16, new_weight: u16) void {
        assert(buffer_index < self.capacity);
        assert(new_weight > 0);
        const prev_weight = self.buffer_to_weight[buffer_index];
        assert(prev_weight > 0);

        if (prev_weight == new_weight) {
            return;
        }
        self.buffer_to_weight[buffer_index] = new_weight;
        const heap_idx = self.buffer_to_heap[buffer_index];
        assert(heap_idx < self.len);

        if (new_weight < prev_weight) {
            self.pull_up(heap_idx);
        } else {
            self.push_down(heap_idx);
        }
    }

    /// Verify all heap ordering and index-bijection invariants without allocating.
    pub fn check(self: *const BufferWeightMap) void {
        assert(self.len <= self.capacity);
        assert(self.heap_to_buffer.len == self.capacity);
        assert(self.buffer_to_weight.len == self.capacity);
        assert(self.buffer_to_heap.len == self.capacity);

        var non_zero_count: u32 = 0;
        var b: u16 = 0;
        while (b < self.capacity) : (b += 1) {
            if (self.buffer_to_weight[b] != 0) {
                non_zero_count += 1;
                const h = self.buffer_to_heap[b];
                assert(h < self.len);
                assert(self.heap_to_buffer[h] == b);
            }
        }
        assert(non_zero_count == self.len);

        var i: u16 = 0;
        while (i < self.len) : (i += 1) {
            const buf_idx = self.heap_to_buffer[i];
            assert(buf_idx < self.capacity);
            assert(self.buffer_to_heap[buf_idx] == i);
            const weight = self.buffer_to_weight[buf_idx];
            assert(weight > 0);

            const left: u32 = 2 * @as(u32, i) + 1;
            if (left < self.len) {
                assert(weight <= self.heap_weight(@intCast(left)));
            }
            const right: u32 = 2 * @as(u32, i) + 2;
            if (right < self.len) {
                assert(weight <= self.heap_weight(@intCast(right)));
            }
        }
    }

    fn heap_weight(self: *const BufferWeightMap, heap_idx: u16) u16 {
        assert(heap_idx < self.len);
        const buf_idx = self.heap_to_buffer[heap_idx];
        const weight = self.buffer_to_weight[buf_idx];
        assert(weight > 0);
        return weight;
    }

    fn swap_nodes(self: *BufferWeightMap, heap_a: u16, heap_b: u16) void {
        assert(heap_a < self.len);
        assert(heap_b < self.len);
        const buf_a = self.heap_to_buffer[heap_a];
        const buf_b = self.heap_to_buffer[heap_b];

        self.heap_to_buffer[heap_a] = buf_b;
        self.heap_to_buffer[heap_b] = buf_a;
        self.buffer_to_heap[buf_a] = heap_b;
        self.buffer_to_heap[buf_b] = heap_a;
    }

    fn pull_up(self: *BufferWeightMap, start_idx: u16) void {
        assert(start_idx < self.len);
        var idx = start_idx;
        var steps: u8 = 0;
        while (idx > 0 and steps < tree_depth_max) : (steps += 1) {
            const parent: u16 = (idx - 1) / 2;
            if (self.heap_weight(parent) <= self.heap_weight(idx)) {
                break;
            }
            self.swap_nodes(idx, parent);
            idx = parent;
        }
        assert(steps < tree_depth_max);
    }

    fn push_down(self: *BufferWeightMap, start_idx: u16) void {
        assert(start_idx < self.len);
        var idx = start_idx;
        var steps: u8 = 0;
        while (steps < tree_depth_max) : (steps += 1) {
            var smallest = idx;
            const left: u32 = 2 * @as(u32, idx) + 1;
            if (left < self.len) {
                const left_u16: u16 = @intCast(left);
                if (self.heap_weight(left_u16) < self.heap_weight(smallest)) {
                    smallest = left_u16;
                }
            }
            const right: u32 = 2 * @as(u32, idx) + 2;
            if (right < self.len) {
                const right_u16: u16 = @intCast(right);
                if (self.heap_weight(right_u16) < self.heap_weight(smallest)) {
                    smallest = right_u16;
                }
            }
            if (smallest == idx) {
                break;
            }
            self.swap_nodes(idx, smallest);
            idx = smallest;
        }
        assert(steps < tree_depth_max);
    }
};
