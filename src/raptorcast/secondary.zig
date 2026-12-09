const std = @import("std");
const stdx = @import("stdx");
const crypto = @import("crypto");
const peer_discovery = @import("peer_discovery");

pub const group_message = @import("group_message.zig");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const NodeId = group_message.NodeId;
pub const NameRecord = group_message.NameRecord;
pub const MonadNameRecord = group_message.MonadNameRecord;
pub const RoundSpan = group_message.RoundSpan;
pub const MessageTag = group_message.MessageTag;
pub const NoConfirmReason = group_message.NoConfirmReason;
pub const PrepareGroup = group_message.PrepareGroup;
pub const PrepareGroupResponse = group_message.PrepareGroupResponse;
pub const ConfirmGroup = group_message.ConfirmGroup;
pub const NoConfirm = group_message.NoConfirm;
pub const PeerParticipation = group_message.PeerParticipation;
pub const PeerParticipationReport = group_message.PeerParticipationReport;
pub const FullNodesGroupMessage = group_message.FullNodesGroupMessage;
pub const peers_in_group_max = group_message.peers_in_group_max;
pub const participation_score_max = group_message.participation_score_max;
pub const group_message_version = group_message.group_message_version;

pub const max_groups_per_validator: u8 = 16;
pub const max_accepted_round_span: u64 = 960;
pub const pending_scores_groups_max: u8 = 2;

pub const EpochValidators = struct {
    epoch: u64,
    validators: []const NodeId,
};

/// DIV-011: Returns true if `sender` is registered in `current_epoch` or `current_epoch + 1`.
pub fn is_authorized_validator(
    sender: *const NodeId,
    current_epoch: u64,
    epoch_sets: []const EpochValidators,
) bool {
    assert(is_valid_node_id(sender));
    assert(epoch_sets.len <= std.math.maxInt(u32));
    const has_next = current_epoch < std.math.maxInt(u64);
    const next_epoch = if (has_next) current_epoch + 1 else current_epoch;

    for (epoch_sets) |entry| {
        const epoch_matches = entry.epoch == current_epoch or
            (has_next and entry.epoch == next_epoch);
        if (!epoch_matches) continue;
        if (contains_node_id(entry.validators, sender)) {
            return true;
        }
    }
    return false;
}

/// DIV-011: Validates sender identity and epoch validator authorization for a group message.
/// Validator-originated messages (`PrepareGroup`, `ConfirmGroup`, `NoConfirm`) are authorized
/// for validators in either `current_epoch` or `current_epoch + 1`.
pub fn authorize_group_message_sender(
    sender: *const NodeId,
    message: *const FullNodesGroupMessage,
    current_epoch: u64,
    epoch_sets: []const EpochValidators,
) bool {
    assert(is_valid_node_id(sender));
    assert(@intFromEnum(message.*) >= 1);
    assert(@intFromEnum(message.*) <= 5);
    return switch (message.*) {
        .prepare_group => |*m| m.validator_id.eql(sender) and
            is_authorized_validator(sender, current_epoch, epoch_sets),
        .confirm_group => |*m| m.prepare.validator_id.eql(sender) and
            is_authorized_validator(sender, current_epoch, epoch_sets),
        .no_confirm => |*m| m.prepare.validator_id.eql(sender) and
            is_authorized_validator(sender, current_epoch, epoch_sets),
        .prepare_group_response => |*m| m.node_id.eql(sender),
        .participation_report => |*m| m.reporter.eql(sender),
    };
}

pub const PublisherError = std.mem.Allocator.Error || error{
    InvalidConfig,
};

pub const PublisherConfig = struct {
    max_group_size: u16,
    round_span: u64,
    invite_lookahead: u64,
    max_invite_wait: u64,
    deadline_round_dist: u64,
    init_empty_round_span: u64,

    pub fn validate(self: *const PublisherConfig) PublisherError!void {
        if (self.max_group_size == 0 or self.max_group_size > peers_in_group_max) {
            return error.InvalidConfig;
        }
        if (self.round_span == 0 or self.round_span > max_accepted_round_span) {
            return error.InvalidConfig;
        }
        const min_init_span = std.math.add(
            u64,
            self.max_invite_wait,
            self.deadline_round_dist,
        ) catch return error.InvalidConfig;
        if (self.init_empty_round_span == 0 or self.init_empty_round_span < min_init_span) {
            return error.InvalidConfig;
        }
        if (self.invite_lookahead < min_init_span) {
            return error.InvalidConfig;
        }
        assert(self.max_group_size <= peers_in_group_max);
        assert(self.round_span <= max_accepted_round_span);
    }
};

pub const PublisherInitOptions = struct {
    validator_node_id: NodeId,
    config: PublisherConfig,
    prioritized_full_nodes: []const NodeId,
    schedule_capacity: u32,
    candidates_capacity: u32,
    name_records_capacity: u32,
    clock: *const stdx.Clock,
    prng_seed: u64,
};

pub const PublisherMetrics = struct {
    current_group_size: u64 = 0,
    sent_invites: u64 = 0,
    confirmed_groups: u64 = 0,
    no_confirms_sent: u64 = 0,
    reports_accepted: u64 = 0,
    reports_rejected: u64 = 0,
    non_monotonic_rounds_ignored: u64 = 0,
};

pub const CurrentGroupTag = enum(u8) {
    init,
    active,
    inactive,
};

pub const CurrentGroupView = union(CurrentGroupTag) {
    init: void,
    active: struct {
        round_span: RoundSpan,
        members: []const NodeId,
    },
    inactive: struct {
        round_span: RoundSpan,
    },
};

pub const PublisherStepOutput = union(enum(u8)) {
    prepare_group: struct {
        message: PrepareGroup,
        recipients: []const NodeId,
    },
    confirm_group: struct {
        message: *const ConfirmGroup,
        recipients: []const NodeId,
    },
};

pub const CandidateResponseOutput = struct {
    recipient: NodeId,
    no_confirm: NoConfirm,
};

const PeerRecordEntry = struct {
    active: bool,
    node_id: NodeId,
    record: MonadNameRecord,
};

const ScheduledGroupSlot = struct {
    active: bool,
    start_round: u64,
    end_round: u64,
    next_invite_tp: u64,
    num_invites_sent: u32,
    candidates_len: u32,
    accepted_len: u16,
    rejected_len: u32,
    overflowed_len: u32,

    fn is_locked(self: *const ScheduledGroupSlot) bool {
        assert(self.active);
        assert(self.start_round < self.end_round);
        return self.next_invite_tp == std.math.maxInt(u64);
    }
};

const PendingScoresSlot = struct {
    active: bool,
    round_span: RoundSpan,
    members_len: u16,
    reporters_len: u16,
};

/// Static-memory Secondary RaptorCast Publisher state machine.
pub const Publisher = struct {
    validator_node_id: NodeId,
    config: PublisherConfig,
    schedule_capacity: u32,
    candidates_capacity: u32,
    name_records_capacity: u32,

    clock: *const stdx.Clock,
    prng: stdx.Prng,
    curr_epoch: u64,
    curr_round: u64,
    has_entered_round: bool,

    curr_group_tag: CurrentGroupTag,
    curr_group_span: RoundSpan,
    curr_group_members: []NodeId,
    curr_group_members_len: u16,

    always_ask_full_nodes: []NodeId,
    always_ask_len: u32,
    peer_disc_full_nodes: []NodeId,
    peer_disc_len: u32,
    shuffle_scratch: []NodeId,

    peer_records: []PeerRecordEntry,
    peer_records_len: u32,

    schedule_slots: []ScheduledGroupSlot,
    sched_candidates: []NodeId,
    sched_accepted: []NodeId,
    sched_rejected: []NodeId,
    sched_overflowed: []NodeId,

    pending_scores: [pending_scores_groups_max]PendingScoresSlot,
    pending_score_members: []NodeId,
    pending_score_reporters: []NodeId,
    pending_score_values: []u8,
    pending_score_counts: []u16,

    outbound_confirm: *ConfirmGroup,
    outbound_recipients: []NodeId,
    metrics: PublisherMetrics,

    pub fn init(
        self: *Publisher,
        gpa: std.mem.Allocator,
        options: *const PublisherInitOptions,
    ) PublisherError!void {
        assert(is_valid_node_id(&options.validator_node_id));
        try options.config.validate();
        if (options.schedule_capacity == 0 or options.candidates_capacity == 0) {
            return error.InvalidConfig;
        }
        if (options.candidates_capacity < options.config.max_group_size) {
            return error.InvalidConfig;
        }

        const max_group_u32: u32 = options.config.max_group_size;
        const sched_cap = options.schedule_capacity;
        const cand_cap = options.candidates_capacity;
        const total_cand = @as(usize, sched_cap) * @as(usize, cand_cap);
        const total_acc = @as(usize, sched_cap) * @as(usize, max_group_u32);
        const score_slots: usize = pending_scores_groups_max;
        const score_members_total = score_slots * @as(usize, max_group_u32);
        const score_matrix_total = score_members_total * @as(usize, max_group_u32);

        self.* = .{
            .validator_node_id = options.validator_node_id,
            .config = options.config,
            .schedule_capacity = sched_cap,
            .candidates_capacity = cand_cap,
            .name_records_capacity = options.name_records_capacity,
            .clock = options.clock,
            .prng = stdx.Prng.from_seed(options.prng_seed),
            .curr_epoch = 0,
            .curr_round = 0,
            .has_entered_round = false,
            .curr_group_tag = .init,
            .curr_group_span = .{ .start = 0, .end = 1 },
            .curr_group_members = try gpa.alloc(NodeId, max_group_u32),
            .curr_group_members_len = 0,
            .always_ask_full_nodes = try gpa.alloc(NodeId, cand_cap),
            .always_ask_len = 0,
            .peer_disc_full_nodes = try gpa.alloc(NodeId, cand_cap),
            .peer_disc_len = 0,
            .shuffle_scratch = try gpa.alloc(NodeId, cand_cap),
            .peer_records = try gpa.alloc(PeerRecordEntry, options.name_records_capacity),
            .peer_records_len = 0,
            .schedule_slots = try gpa.alloc(ScheduledGroupSlot, sched_cap),
            .sched_candidates = try gpa.alloc(NodeId, total_cand),
            .sched_accepted = try gpa.alloc(NodeId, total_acc),
            .sched_rejected = try gpa.alloc(NodeId, total_cand),
            .sched_overflowed = try gpa.alloc(NodeId, total_cand),
            .pending_scores = undefined,
            .pending_score_members = try gpa.alloc(NodeId, score_members_total),
            .pending_score_reporters = try gpa.alloc(NodeId, score_members_total),
            .pending_score_values = try gpa.alloc(u8, score_matrix_total),
            .pending_score_counts = try gpa.alloc(u16, score_members_total),
            .outbound_confirm = try gpa.create(ConfirmGroup),
            .outbound_recipients = try gpa.alloc(NodeId, max_group_u32),
            .metrics = .{},
        };

        self.init_zero_tables();
        self.update_always_ask_full_nodes(options.prioritized_full_nodes);
        assert(self.curr_group_tag == .init);
    }

    fn init_zero_tables(self: *Publisher) void {
        assert(self.schedule_slots.len == self.schedule_capacity);
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            self.schedule_slots[idx].active = false;
        }
        var rec_idx: u32 = 0;
        while (rec_idx < self.name_records_capacity) : (rec_idx += 1) {
            self.peer_records[rec_idx].active = false;
        }
        var score_idx: u8 = 0;
        while (score_idx < pending_scores_groups_max) : (score_idx += 1) {
            self.pending_scores[score_idx].active = false;
        }
        assert(self.peer_records_len == 0);
    }

    pub fn current_group(self: *const Publisher) CurrentGroupView {
        assert(self.curr_group_members_len <= self.config.max_group_size);
        assert(self.curr_group_tag != .active or self.curr_group_members_len > 0);
        return switch (self.curr_group_tag) {
            .init => .init,
            .active => .{ .active = .{
                .round_span = self.curr_group_span,
                .members = self.curr_group_members[0..self.curr_group_members_len],
            } },
            .inactive => .{ .inactive = .{ .round_span = self.curr_group_span } },
        };
    }

    pub fn current_raptorcast_group(self: *const Publisher) ?[]const NodeId {
        assert(self.curr_group_members_len <= self.config.max_group_size);
        if (self.curr_group_tag != .active) {
            return null;
        }
        if (!self.curr_group_span.contains(self.curr_round)) {
            return null;
        }
        assert(self.curr_group_members_len > 0);
        return self.curr_group_members[0..self.curr_group_members_len];
    }

    pub fn enter_round(self: *Publisher, epoch: u64, round: u64) ?PublisherStepOutput {
        assert(round < std.math.maxInt(u64));
        if (self.has_entered_round and round <= self.curr_round) {
            self.metrics.non_monotonic_rounds_ignored += 1;
            return null;
        }
        self.curr_epoch = epoch;
        self.curr_round = round;
        self.has_entered_round = true;

        self.advance_current_group(round);
        assert(self.curr_group_tag != .init);
        return self.step_until(round);
    }

    pub fn update_always_ask_full_nodes(self: *Publisher, nodes: []const NodeId) void {
        assert(self.candidates_capacity > 0);
        self.always_ask_len = 0;
        for (nodes) |*node| {
            if (self.always_ask_len >= self.candidates_capacity) break;
            if (node.eql(&self.validator_node_id)) continue;
            if (contains_node_id(self.always_ask_full_nodes[0..self.always_ask_len], node)) {
                continue;
            }
            self.always_ask_full_nodes[self.always_ask_len] = node.*;
            self.always_ask_len += 1;
        }

        // Remove prioritized nodes from peer_disc list so we never double-invite.
        var write_idx: u32 = 0;
        var read_idx: u32 = 0;
        while (read_idx < self.peer_disc_len) : (read_idx += 1) {
            const candidate = &self.peer_disc_full_nodes[read_idx];
            if (!contains_node_id(
                self.always_ask_full_nodes[0..self.always_ask_len],
                candidate,
            )) {
                self.peer_disc_full_nodes[write_idx] = candidate.*;
                write_idx += 1;
            }
        }
        self.peer_disc_len = write_idx;
        assert(self.always_ask_len <= self.candidates_capacity);
    }

    pub fn upsert_peer_disc_full_nodes(self: *Publisher, nodes: []const NodeId) void {
        assert(self.candidates_capacity > 0);
        self.peer_disc_len = 0;
        for (nodes) |*node| {
            if (self.peer_disc_len >= self.candidates_capacity) break;
            if (node.eql(&self.validator_node_id)) continue;
            if (contains_node_id(self.always_ask_full_nodes[0..self.always_ask_len], node)) {
                continue;
            }
            if (contains_node_id(self.peer_disc_full_nodes[0..self.peer_disc_len], node)) {
                continue;
            }
            self.peer_disc_full_nodes[self.peer_disc_len] = node.*;
            self.peer_disc_len += 1;
        }
        assert(self.peer_disc_len <= self.candidates_capacity);
    }

    pub fn upsert_peer_name_record(
        self: *Publisher,
        node_id: *const NodeId,
        record: *const MonadNameRecord,
    ) bool {
        assert(is_valid_node_id(node_id));
        assert(record.signature.recid <= 3);

        var free_slot: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.name_records_capacity) : (idx += 1) {
            if (self.peer_records[idx].active) {
                if (self.peer_records[idx].node_id.eql(node_id)) {
                    self.peer_records[idx].record = record.*;
                    return true;
                }
            } else if (free_slot == null) {
                free_slot = idx;
            }
        }

        const slot = free_slot orelse return false;
        self.peer_records[slot] = .{
            .active = true,
            .node_id = node_id.*,
            .record = record.*,
        };
        self.peer_records_len += 1;
        assert(self.peer_records_len <= self.name_records_capacity);
        return true;
    }

    pub fn on_candidate_response(
        self: *Publisher,
        msg: *const FullNodesGroupMessage,
    ) ?CandidateResponseOutput {
        assert(@intFromEnum(msg.*) >= 1 and @intFromEnum(msg.*) <= 5);
        switch (msg.*) {
            .prepare_group_response => |*resp| {
                const slot_idx = self.find_schedule_by_start(resp.req.start_round) orelse {
                    return null;
                };
                return self.handle_slot_response(slot_idx, resp);
            },
            .participation_report => |*report| {
                self.handle_participation_report(report);
                return null;
            },
            else => {
                assert(msg.* != .prepare_group_response);
                return null;
            },
        }
    }

    pub fn pending_scores_count(self: *const Publisher) u8 {
        var count: u8 = 0;
        var idx: u8 = 0;
        while (idx < pending_scores_groups_max) : (idx += 1) {
            if (self.pending_scores[idx].active) {
                count += 1;
            }
        }
        assert(count <= pending_scores_groups_max);
        assert(pending_scores_groups_max == 2);
        return count;
    }

    pub fn peer_scores_for_span(
        self: *const Publisher,
        round_span: RoundSpan,
        peer: *const NodeId,
    ) ?[]const u8 {
        assert(is_valid_node_id(peer));
        const slot_idx = self.find_pending_scores(round_span) orelse return null;
        const members = self.score_slot_members(slot_idx);
        const peer_idx = find_node_index(members, peer) orelse return null;
        const count = self.score_slot_counts(slot_idx)[peer_idx];
        const row = self.score_slot_peer_row(slot_idx, peer_idx);
        assert(count <= self.config.max_group_size);
        return row[0..count];
    }

    fn advance_current_group(self: *Publisher, new_round: u64) void {
        assert(new_round < std.math.maxInt(u64));
        if (self.curr_group_contains(new_round)) {
            return;
        }

        // Expire scheduled groups whose end_round <= new_round.
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            const slot = &self.schedule_slots[idx];
            if (slot.active and slot.end_round <= new_round) {
                slot.active = false;
            }
        }

        const earliest = self.find_earliest_scheduled() orelse {
            self.set_inactive_group(new_round, self.config.init_empty_round_span);
            return;
        };

        const group_start = self.schedule_slots[earliest].start_round;
        if (group_start > new_round) {
            self.set_inactive_group(new_round, self.config.init_empty_round_span);
            return;
        }

        self.finalize_scheduled_slot(earliest);
        assert(self.curr_group_tag == .active or self.curr_group_tag == .inactive);
    }

    fn set_inactive_group(self: *Publisher, start_round: u64, length: u64) void {
        assert(length >= 1);
        const end_round = start_round +| length;
        assert(end_round > start_round);
        self.curr_group_tag = .inactive;
        self.curr_group_span = .{ .start = start_round, .end = end_round };
        self.curr_group_members_len = 0;
        self.metrics.current_group_size = 0;
    }

    fn finalize_scheduled_slot(self: *Publisher, slot_idx: u32) void {
        assert(slot_idx < self.schedule_capacity);
        const slot = &self.schedule_slots[slot_idx];
        assert(slot.active);
        const span = RoundSpan{ .start = slot.start_round, .end = slot.end_round };
        const accepted = self.slot_accepted_slice(slot_idx);
        slot.active = false;

        if (accepted.len == 0) {
            self.curr_group_tag = .inactive;
            self.curr_group_span = span;
            self.curr_group_members_len = 0;
            self.metrics.current_group_size = 0;
            return;
        }

        const count: u16 = @intCast(accepted.len);
        @memcpy(self.curr_group_members[0..count], accepted);
        self.curr_group_members_len = count;
        self.curr_group_span = span;
        self.curr_group_tag = .active;
        self.metrics.current_group_size = count;
        self.register_pending_scores(span, self.curr_group_members[0..count]);
    }

    fn step_until(self: *Publisher, time_point: u64) ?PublisherStepOutput {
        assert(time_point < std.math.maxInt(u64));
        assert(self.schedule_capacity > 0);
        const schedule_end = self.compute_schedule_end();

        // Service scheduled groups in ascending start_round order.
        var last_start: ?u64 = null;
        var visited: u32 = 0;
        while (visited < self.schedule_capacity) : (visited += 1) {
            const next_idx = self.find_next_scheduled_after(last_start) orelse break;
            last_start = self.schedule_slots[next_idx].start_round;
            if (self.advance_slot_invites(next_idx, time_point)) |out| {
                return out;
            }
        }

        const lookahead_limit = time_point +| self.config.invite_lookahead;
        if (schedule_end < lookahead_limit) {
            const new_slot = self.allocate_scheduled_slot(schedule_end) orelse return null;
            return self.advance_slot_invites(new_slot, time_point);
        }
        return null;
    }

    fn allocate_scheduled_slot(self: *Publisher, start_round: u64) ?u32 {
        assert(self.config.round_span >= 1);
        var free_idx: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            if (!self.schedule_slots[idx].active) {
                free_idx = idx;
                break;
            }
        }
        const slot_idx = free_idx orelse return null;

        const end_round = start_round +| self.config.round_span;
        if (end_round <= start_round) return null;

        const dest = self.slot_candidates_buf(slot_idx);
        const cap = self.candidates_capacity;
        var count: u32 = 0;
        var prio_idx: u32 = 0;
        while (prio_idx < self.always_ask_len and count < cap) : (prio_idx += 1) {
            dest[count] = self.always_ask_full_nodes[prio_idx];
            count += 1;
        }

        if (self.peer_disc_len > 0) {
            @memcpy(
                self.shuffle_scratch[0..self.peer_disc_len],
                self.peer_disc_full_nodes[0..self.peer_disc_len],
            );
            shuffle_node_ids(self.shuffle_scratch[0..self.peer_disc_len], &self.prng);
            var pub_idx: u32 = 0;
            while (pub_idx < self.peer_disc_len and count < cap) : (pub_idx += 1) {
                dest[count] = self.shuffle_scratch[pub_idx];
                count += 1;
            }
        }

        self.schedule_slots[slot_idx] = .{
            .active = true,
            .start_round = start_round,
            .end_round = end_round,
            .next_invite_tp = 0,
            .num_invites_sent = 0,
            .candidates_len = count,
            .accepted_len = 0,
            .rejected_len = 0,
            .overflowed_len = 0,
        };
        assert(self.schedule_slots[slot_idx].active);
        return slot_idx;
    }

    fn advance_slot_invites(
        self: *Publisher,
        slot_idx: u32,
        time_point: u64,
    ) ?PublisherStepOutput {
        assert(slot_idx < self.schedule_capacity);
        const slot = &self.schedule_slots[slot_idx];
        assert(slot.active);
        if (time_point < slot.next_invite_tp) {
            return null;
        }

        const prep = PrepareGroup{
            .validator_id = self.validator_node_id,
            .max_group_size = self.config.max_group_size,
            .start_round = slot.start_round,
            .end_round = slot.end_round,
        };

        const reached_target = slot.accepted_len >= self.config.max_group_size;
        const exhausted = slot.num_invites_sent >= slot.candidates_len;
        const past_deadline = (time_point +| self.config.deadline_round_dist) >= slot.start_round;
        if (reached_target or exhausted or past_deadline) {
            return self.lock_and_build_confirm(slot_idx, &prep);
        }

        slot.next_invite_tp = time_point +| self.config.max_invite_wait;
        const missing: u32 = @as(u32, self.config.max_group_size) - @as(u32, slot.accepted_len);
        const remaining: u32 = slot.candidates_len - slot.num_invites_sent;
        const batch_len: u32 = @min(missing, remaining);
        assert(batch_len > 0);
        assert(batch_len <= self.config.max_group_size);

        const cands = self.slot_candidates_buf(slot_idx);
        const start = slot.num_invites_sent;
        @memcpy(self.outbound_recipients[0..batch_len], cands[start .. start + batch_len]);
        slot.num_invites_sent += batch_len;
        self.metrics.sent_invites += batch_len;

        return .{ .prepare_group = .{
            .message = prep,
            .recipients = self.outbound_recipients[0..batch_len],
        } };
    }

    fn lock_and_build_confirm(
        self: *Publisher,
        slot_idx: u32,
        prep: *const PrepareGroup,
    ) ?PublisherStepOutput {
        assert(slot_idx < self.schedule_capacity);
        const slot = &self.schedule_slots[slot_idx];
        assert(slot.active);
        slot.next_invite_tp = std.math.maxInt(u64);
        ConfirmGroup.init_empty(self.outbound_confirm, prep);

        const accepted_buf = self.slot_accepted_buf(slot_idx);
        var kept_len: u16 = 0;
        var idx: u16 = 0;
        while (idx < slot.accepted_len) : (idx += 1) {
            const peer = &accepted_buf[idx];
            const record = self.find_peer_name_record(peer) orelse continue;
            self.outbound_confirm.push_peer(peer) catch unreachable;
            self.outbound_confirm.push_name_record(record) catch unreachable;
            accepted_buf[kept_len] = peer.*;
            self.outbound_recipients[kept_len] = peer.*;
            kept_len += 1;
        }
        slot.accepted_len = kept_len;
        assert(self.outbound_confirm.peers_len == self.outbound_confirm.name_records_len);
        if (kept_len == 0) {
            return null;
        }
        self.metrics.confirmed_groups += 1;

        return .{ .confirm_group = .{
            .message = self.outbound_confirm,
            .recipients = self.outbound_recipients[0..kept_len],
        } };
    }

    fn handle_slot_response(
        self: *Publisher,
        slot_idx: u32,
        resp: *const PrepareGroupResponse,
    ) ?CandidateResponseOutput {
        assert(slot_idx < self.schedule_capacity);
        const slot = &self.schedule_slots[slot_idx];
        assert(slot.active);
        if (slot.is_locked()) return null;
        if (!resp.req.validator_id.eql(&self.validator_node_id)) return null;
        if (resp.req.end_round != slot.end_round) return null;

        const candidate = &resp.node_id;
        const invited_len = @min(slot.candidates_len, slot.num_invites_sent);
        const invited = self.slot_candidates_buf(slot_idx)[0..invited_len];
        if (!contains_node_id(invited, candidate)) return null;
        if (contains_node_id(self.slot_accepted_slice(slot_idx), candidate)) return null;
        if (contains_node_id(self.slot_rejected_slice(slot_idx), candidate)) return null;
        if (contains_node_id(self.slot_overflowed_slice(slot_idx), candidate)) return null;

        if (resp.accept) {
            if (slot.accepted_len >= self.config.max_group_size) {
                const overflow = self.slot_overflowed_buf(slot_idx);
                if (slot.overflowed_len < self.candidates_capacity) {
                    overflow[slot.overflowed_len] = candidate.*;
                    slot.overflowed_len += 1;
                }
                self.metrics.no_confirms_sent += 1;
                return CandidateResponseOutput{
                    .recipient = candidate.*,
                    .no_confirm = .{
                        .prepare = resp.req,
                        .reason = .group_full,
                    },
                };
            }
            const accepted = self.slot_accepted_buf(slot_idx);
            accepted[slot.accepted_len] = candidate.*;
            slot.accepted_len += 1;
        } else {
            const rejected = self.slot_rejected_buf(slot_idx);
            if (slot.rejected_len < self.candidates_capacity) {
                rejected[slot.rejected_len] = candidate.*;
                slot.rejected_len += 1;
            }
        }
        return null;
    }

    fn handle_participation_report(
        self: *Publisher,
        report: *const PeerParticipationReport,
    ) void {
        assert(report.peer_scores_len <= peers_in_group_max);
        if (!report.validator_id.eql(&self.validator_node_id)) {
            self.metrics.reports_rejected += 1;
            return;
        }
        const slot_idx = self.find_pending_scores(report.round_span) orelse {
            self.metrics.reports_rejected += 1;
            return;
        };
        if (!self.validate_participation_report(slot_idx, report)) {
            self.metrics.reports_rejected += 1;
            return;
        }

        const slot = &self.pending_scores[slot_idx];
        const reporters = self.score_slot_reporters_buf(slot_idx);
        reporters[slot.reporters_len] = report.reporter;
        slot.reporters_len += 1;

        const members = self.score_slot_members(slot_idx);
        const counts = self.score_slot_counts_mut(slot_idx);
        for (report.scores_slice()) |*entry| {
            const peer_idx = find_node_index(members, &entry.peer) orelse unreachable;
            const row = self.score_slot_peer_row_mut(slot_idx, peer_idx);
            const score_pos = counts[peer_idx];
            assert(score_pos < self.config.max_group_size);
            row[score_pos] = @intCast(entry.participation_score);
            counts[peer_idx] = score_pos + 1;
        }
        self.metrics.reports_accepted += 1;
    }

    fn validate_participation_report(
        self: *const Publisher,
        slot_idx: u8,
        report: *const PeerParticipationReport,
    ) bool {
        assert(slot_idx < pending_scores_groups_max);
        const slot = &self.pending_scores[slot_idx];
        assert(slot.active);
        const members = self.score_slot_members(slot_idx);
        if (!contains_node_id(members, &report.reporter)) return false;

        const reporters = self.score_slot_reporters(slot_idx);
        if (contains_node_id(reporters, &report.reporter)) return false;

        const scores = report.scores_slice();
        var idx: u16 = 0;
        while (idx < scores.len) : (idx += 1) {
            const entry = &scores[idx];
            if (entry.participation_score > participation_score_max) return false;
            if (entry.peer.eql(&report.reporter)) return false;
            if (!contains_node_id(members, &entry.peer)) return false;
            var prev: u16 = 0;
            while (prev < idx) : (prev += 1) {
                if (scores[prev].peer.eql(&entry.peer)) return false;
            }
        }
        return true;
    }

    fn register_pending_scores(
        self: *Publisher,
        round_span: RoundSpan,
        members: []const NodeId,
    ) void {
        assert(members.len > 0);
        assert(members.len <= self.config.max_group_size);

        var target_idx: ?u8 = null;
        var oldest_idx: u8 = 0;
        var oldest_start: u64 = std.math.maxInt(u64);
        var idx: u8 = 0;
        while (idx < pending_scores_groups_max) : (idx += 1) {
            if (self.pending_scores[idx].active) {
                if (self.pending_scores[idx].round_span.eql(round_span)) {
                    target_idx = idx;
                    break;
                }
                if (self.pending_scores[idx].round_span.start < oldest_start) {
                    oldest_start = self.pending_scores[idx].round_span.start;
                    oldest_idx = idx;
                }
            } else if (target_idx == null) {
                target_idx = idx;
            }
        }

        const slot_idx = target_idx orelse oldest_idx;
        const count: u16 = @intCast(members.len);
        const members_buf = self.score_slot_members_buf(slot_idx);
        @memcpy(members_buf[0..count], members);
        const counts = self.score_slot_counts_mut(slot_idx);
        @memset(counts, 0);

        self.pending_scores[slot_idx] = .{
            .active = true,
            .round_span = round_span,
            .members_len = count,
            .reporters_len = 0,
        };
    }

    fn curr_group_contains(self: *const Publisher, round: u64) bool {
        if (self.curr_group_tag != .init) {
            assert(self.curr_group_span.start < self.curr_group_span.end);
        }
        const result = switch (self.curr_group_tag) {
            .init => false,
            .active, .inactive => self.curr_group_span.contains(round),
        };
        assert(!result or self.curr_group_tag != .init);
        return result;
    }

    fn compute_schedule_end(self: *const Publisher) u64 {
        var found = false;
        var latest_start: u64 = 0;
        var latest_end: u64 = 0;
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            const slot = &self.schedule_slots[idx];
            if (!slot.active) continue;
            if (!found or slot.start_round > latest_start) {
                found = true;
                latest_start = slot.start_round;
                latest_end = slot.end_round;
            }
        }
        if (found) {
            assert(latest_end > latest_start);
            return latest_end;
        }
        const curr_end: u64 = switch (self.curr_group_tag) {
            .init => 0,
            .active, .inactive => self.curr_group_span.end,
        };
        assert(self.curr_group_tag == .init or curr_end > self.curr_group_span.start);
        return curr_end;
    }

    fn find_earliest_scheduled(self: *const Publisher) ?u32 {
        assert(self.schedule_capacity > 0);
        var best: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            if (!self.schedule_slots[idx].active) continue;
            if (best == null or
                self.schedule_slots[idx].start_round < self.schedule_slots[best.?].start_round)
            {
                best = idx;
            }
        }
        if (best) |b| assert(self.schedule_slots[b].active);
        return best;
    }

    fn find_next_scheduled_after(self: *const Publisher, after_start: ?u64) ?u32 {
        assert(self.schedule_capacity > 0);
        var best: ?u32 = null;
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            const slot = &self.schedule_slots[idx];
            if (!slot.active) continue;
            if (after_start) |prev| {
                if (slot.start_round <= prev) continue;
            }
            if (best == null or slot.start_round < self.schedule_slots[best.?].start_round) {
                best = idx;
            }
        }
        if (best) |b| assert(self.schedule_slots[b].active);
        return best;
    }

    fn find_schedule_by_start(self: *const Publisher, start_round: u64) ?u32 {
        assert(self.schedule_capacity > 0);
        var idx: u32 = 0;
        while (idx < self.schedule_capacity) : (idx += 1) {
            if (self.schedule_slots[idx].active and
                self.schedule_slots[idx].start_round == start_round)
            {
                assert(self.schedule_slots[idx].end_round > start_round);
                return idx;
            }
        }
        return null;
    }

    fn find_peer_name_record(
        self: *const Publisher,
        node_id: *const NodeId,
    ) ?*const MonadNameRecord {
        assert(is_valid_node_id(node_id));
        var idx: u32 = 0;
        while (idx < self.name_records_capacity) : (idx += 1) {
            if (self.peer_records[idx].active and self.peer_records[idx].node_id.eql(node_id)) {
                assert(self.peer_records[idx].record.signature.recid <= 3);
                return &self.peer_records[idx].record;
            }
        }
        return null;
    }

    fn find_pending_scores(self: *const Publisher, round_span: RoundSpan) ?u8 {
        assert(round_span.start < round_span.end);
        var idx: u8 = 0;
        while (idx < pending_scores_groups_max) : (idx += 1) {
            if (self.pending_scores[idx].active and
                self.pending_scores[idx].round_span.eql(round_span))
            {
                assert(self.pending_scores[idx].members_len > 0);
                return idx;
            }
        }
        return null;
    }

    fn slot_candidates_buf(self: *Publisher, slot_idx: u32) []NodeId {
        assert(slot_idx < self.schedule_capacity);
        const start = @as(usize, slot_idx) * @as(usize, self.candidates_capacity);
        const end = start + @as(usize, self.candidates_capacity);
        assert(end <= self.sched_candidates.len);
        return self.sched_candidates[start..end];
    }

    fn slot_accepted_buf(self: *Publisher, slot_idx: u32) []NodeId {
        assert(slot_idx < self.schedule_capacity);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        assert(start + stride <= self.sched_accepted.len);
        return self.sched_accepted[start .. start + stride];
    }

    fn slot_accepted_slice(self: *const Publisher, slot_idx: u32) []const NodeId {
        assert(slot_idx < self.schedule_capacity);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        const len: usize = self.schedule_slots[slot_idx].accepted_len;
        assert(len <= stride);
        return self.sched_accepted[start .. start + len];
    }

    fn slot_rejected_buf(self: *Publisher, slot_idx: u32) []NodeId {
        assert(slot_idx < self.schedule_capacity);
        const start = @as(usize, slot_idx) * @as(usize, self.candidates_capacity);
        const end = start + @as(usize, self.candidates_capacity);
        assert(end <= self.sched_rejected.len);
        return self.sched_rejected[start..end];
    }

    fn slot_rejected_slice(self: *const Publisher, slot_idx: u32) []const NodeId {
        assert(slot_idx < self.schedule_capacity);
        const start = @as(usize, slot_idx) * @as(usize, self.candidates_capacity);
        const len: usize = self.schedule_slots[slot_idx].rejected_len;
        assert(len <= self.candidates_capacity);
        return self.sched_rejected[start .. start + len];
    }

    fn slot_overflowed_buf(self: *Publisher, slot_idx: u32) []NodeId {
        assert(slot_idx < self.schedule_capacity);
        const start = @as(usize, slot_idx) * @as(usize, self.candidates_capacity);
        const end = start + @as(usize, self.candidates_capacity);
        assert(end <= self.sched_overflowed.len);
        return self.sched_overflowed[start..end];
    }

    fn slot_overflowed_slice(self: *const Publisher, slot_idx: u32) []const NodeId {
        assert(slot_idx < self.schedule_capacity);
        const start = @as(usize, slot_idx) * @as(usize, self.candidates_capacity);
        const len: usize = self.schedule_slots[slot_idx].overflowed_len;
        assert(len <= self.candidates_capacity);
        return self.sched_overflowed[start .. start + len];
    }

    fn score_slot_members_buf(self: *Publisher, slot_idx: u8) []NodeId {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        assert(start + stride <= self.pending_score_members.len);
        return self.pending_score_members[start .. start + stride];
    }

    fn score_slot_members(self: *const Publisher, slot_idx: u8) []const NodeId {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        const len: usize = self.pending_scores[slot_idx].members_len;
        assert(len <= stride);
        return self.pending_score_members[start .. start + len];
    }

    fn score_slot_reporters_buf(self: *Publisher, slot_idx: u8) []NodeId {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        assert(start + stride <= self.pending_score_reporters.len);
        return self.pending_score_reporters[start .. start + stride];
    }

    fn score_slot_reporters(self: *const Publisher, slot_idx: u8) []const NodeId {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        const len: usize = self.pending_scores[slot_idx].reporters_len;
        assert(len <= stride);
        return self.pending_score_reporters[start .. start + len];
    }

    fn score_slot_counts_mut(self: *Publisher, slot_idx: u8) []u16 {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        assert(start + stride <= self.pending_score_counts.len);
        return self.pending_score_counts[start .. start + stride];
    }

    fn score_slot_counts(self: *const Publisher, slot_idx: u8) []const u16 {
        assert(slot_idx < pending_scores_groups_max);
        const stride: usize = self.config.max_group_size;
        const start = @as(usize, slot_idx) * stride;
        assert(start + stride <= self.pending_score_counts.len);
        return self.pending_score_counts[start .. start + stride];
    }

    fn score_slot_peer_row_mut(self: *Publisher, slot_idx: u8, peer_idx: u32) []u8 {
        assert(slot_idx < pending_scores_groups_max);
        assert(peer_idx < self.config.max_group_size);
        const stride: usize = self.config.max_group_size;
        const start = (@as(usize, slot_idx) * stride + @as(usize, peer_idx)) * stride;
        assert(start + stride <= self.pending_score_values.len);
        return self.pending_score_values[start .. start + stride];
    }

    fn score_slot_peer_row(self: *const Publisher, slot_idx: u8, peer_idx: u32) []const u8 {
        assert(slot_idx < pending_scores_groups_max);
        assert(peer_idx < self.config.max_group_size);
        const stride: usize = self.config.max_group_size;
        const start = (@as(usize, slot_idx) * stride + @as(usize, peer_idx)) * stride;
        assert(start + stride <= self.pending_score_values.len);
        return self.pending_score_values[start .. start + stride];
    }
};

pub const ClientError = std.mem.Allocator.Error || error{
    InvalidConfig,
};

pub const ClientConfig = struct {
    max_num_group: u16,
    max_group_size: u16,
    invite_future_dist_min: u64,
    invite_future_dist_max: u64,
    invite_accept_heartbeat_ns: u64,

    pub fn validate(self: *const ClientConfig) ClientError!void {
        if (self.max_num_group == 0) {
            return error.InvalidConfig;
        }
        if (self.max_group_size == 0 or self.max_group_size > peers_in_group_max) {
            return error.InvalidConfig;
        }
        if (self.invite_future_dist_max < self.invite_future_dist_min) {
            return error.InvalidConfig;
        }
        assert(self.max_num_group > 0);
        assert(self.max_group_size <= peers_in_group_max);
    }
};

pub const ClientInitOptions = struct {
    client_node_id: NodeId,
    config: ClientConfig,
    validators_capacity: u32,
    actions_capacity: u32,
    clock: *const stdx.Clock,
};

pub const ClientMetrics = struct {
    num_current_groups: u64 = 0,
    received_invites: u64 = 0,
    accepted_invites: u64 = 0,
    rejected_invites: u64 = 0,
    received_confirms: u64 = 0,
    rejected_confirms: u64 = 0,
    evicted_groups: u64 = 0,
    revoked_groups: u64 = 0,
    non_monotonic_rounds_ignored: u64 = 0,
    actions_dropped: u64 = 0,
};

pub const ClientAction = union(enum(u8)) {
    assign_group: struct {
        validator_id: NodeId,
        round_span: RoundSpan,
        peers_offset: u32,
        peers_len: u16,
    },
    revoke_group: struct {
        validator_id: NodeId,
        round_span: RoundSpan,
    },
    update_confirm_peers: struct {
        validator_id: NodeId,
        end_round: u64,
        peers_offset: u32,
        peers_len: u16,
    },
};

const GroupSlotState = enum(u8) {
    empty,
    pending,
    confirmed,
};

const GroupSlot = struct {
    state: GroupSlotState,
    prepare: PrepareGroup,
    members_len: u16,

    fn overlaps(self: *const GroupSlot, start_round: u64, end_round: u64) bool {
        assert(start_round < end_round);
        if (self.state == .empty) return false;
        assert(self.prepare.start_round < self.prepare.end_round);
        return self.prepare.start_round < end_round and start_round < self.prepare.end_round;
    }
};

const ValidatorEntry = struct {
    active: bool,
    validator_id: NodeId,
    slots: [max_groups_per_validator]GroupSlot,

    fn live_count(self: *const ValidatorEntry) u8 {
        assert(self.active);
        var count: u8 = 0;
        var idx: u8 = 0;
        while (idx < max_groups_per_validator) : (idx += 1) {
            if (self.slots[idx].state != .empty) {
                count += 1;
            }
        }
        assert(count <= max_groups_per_validator);
        return count;
    }

    fn has_overlap(self: *const ValidatorEntry, start_round: u64, end_round: u64) bool {
        assert(self.active);
        assert(start_round < end_round);
        var idx: u8 = 0;
        while (idx < max_groups_per_validator) : (idx += 1) {
            if (self.slots[idx].overlaps(start_round, end_round)) {
                return true;
            }
        }
        return false;
    }

    fn find_empty_slot(self: *const ValidatorEntry) ?u8 {
        assert(self.active);
        var idx: u8 = 0;
        while (idx < max_groups_per_validator) : (idx += 1) {
            if (self.slots[idx].state == .empty) {
                assert(self.slots[idx].members_len == 0);
                return idx;
            }
        }
        return null;
    }

    fn find_stalest_slot(self: *const ValidatorEntry) ?u8 {
        assert(self.active);
        var stalest: ?u8 = null;
        var idx: u8 = 0;
        while (idx < max_groups_per_validator) : (idx += 1) {
            const slot = &self.slots[idx];
            if (slot.state == .empty) continue;
            if (stalest == null) {
                stalest = idx;
                continue;
            }
            const prev = &self.slots[stalest.?];
            const smaller_end = slot.prepare.end_round < prev.prepare.end_round;
            const tie_prefer_pending = slot.prepare.end_round == prev.prepare.end_round and
                slot.state == .pending and prev.state == .confirmed;
            if (smaller_end or tie_prefer_pending) {
                stalest = idx;
            }
        }
        if (stalest) |s| assert(self.slots[s].state != .empty);
        return stalest;
    }

    fn find_pending_by_start(self: *const ValidatorEntry, start_round: u64) ?u8 {
        assert(self.active);
        var idx: u8 = 0;
        while (idx < max_groups_per_validator) : (idx += 1) {
            if (self.slots[idx].state == .pending and
                self.slots[idx].prepare.start_round == start_round)
            {
                assert(self.slots[idx].prepare.end_round > start_round);
                return idx;
            }
        }
        return null;
    }
};

/// Static-memory Secondary RaptorCast Client state machine.
/// Enforces `DIV-010` atomic `ConfirmGroup` validation and emits explicit revocation actions
/// when evicting or pruning confirmed groups so primary routing stays synchronized.
pub const Client = struct {
    client_node_id: NodeId,
    config: ClientConfig,
    validators_capacity: u32,
    actions_capacity: u32,

    clock: *const stdx.Clock,
    curr_epoch: u64,
    curr_round: u64,
    has_entered_round: bool,
    has_round_heartbeat: bool,
    last_round_heartbeat_ns: u64,

    validators: []ValidatorEntry,
    group_members_pool: []NodeId,

    actions: []ClientAction,
    actions_len: u32,
    action_peers_pool: []NodeId,
    action_peers_len: u32,

    metrics: ClientMetrics,

    pub fn init(
        self: *Client,
        gpa: std.mem.Allocator,
        options: *const ClientInitOptions,
    ) ClientError!void {
        assert(is_valid_node_id(&options.client_node_id));
        try options.config.validate();
        if (options.validators_capacity < options.config.max_num_group) {
            return error.InvalidConfig;
        }
        if (options.actions_capacity == 0) {
            return error.InvalidConfig;
        }

        const val_cap: usize = options.validators_capacity;
        const max_sz: usize = options.config.max_group_size;
        const act_cap: usize = options.actions_capacity;
        const members_total = val_cap * @as(usize, max_groups_per_validator) * max_sz;
        const act_peers_total = act_cap * max_sz;

        self.* = .{
            .client_node_id = options.client_node_id,
            .config = options.config,
            .validators_capacity = options.validators_capacity,
            .actions_capacity = options.actions_capacity,
            .clock = options.clock,
            .curr_epoch = 0,
            .curr_round = 0,
            .has_entered_round = false,
            .has_round_heartbeat = false,
            .last_round_heartbeat_ns = 0,
            .validators = try gpa.alloc(ValidatorEntry, val_cap),
            .group_members_pool = try gpa.alloc(NodeId, members_total),
            .actions = try gpa.alloc(ClientAction, act_cap),
            .actions_len = 0,
            .action_peers_pool = try gpa.alloc(NodeId, act_peers_total),
            .action_peers_len = 0,
            .metrics = .{},
        };

        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            self.validators[v_idx].active = false;
            var s_idx: u8 = 0;
            while (s_idx < max_groups_per_validator) : (s_idx += 1) {
                self.validators[v_idx].slots[s_idx].state = .empty;
                self.validators[v_idx].slots[s_idx].members_len = 0;
            }
        }
        assert(!self.is_receiving_proposals());
    }

    pub fn is_receiving_proposals(self: *const Client) bool {
        assert(self.clock.monotonic_ns >= self.last_round_heartbeat_ns);
        if (!self.has_round_heartbeat) {
            return false;
        }
        const elapsed_ns = self.clock.elapsed_ns_since(self.last_round_heartbeat_ns);
        const active = elapsed_ns < self.config.invite_accept_heartbeat_ns;
        assert(active == (elapsed_ns < self.config.invite_accept_heartbeat_ns));
        return active;
    }

    pub fn enter_round(self: *Client, epoch: u64, round: u64) void {
        assert(round < std.math.maxInt(u64));
        if (self.has_entered_round and round <= self.curr_round) {
            self.metrics.non_monotonic_rounds_ignored += 1;
            return;
        }
        self.curr_epoch = epoch;
        self.curr_round = round;
        self.has_entered_round = true;
        self.has_round_heartbeat = true;
        self.last_round_heartbeat_ns = self.clock.monotonic_ns;

        const max_start_round = round +| self.config.invite_future_dist_max;
        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            if (!self.validators[v_idx].active) continue;
            self.prune_validator(v_idx, round, max_start_round);
        }

        self.metrics.num_current_groups = self.current_group_count();
        assert(self.is_receiving_proposals() or self.config.invite_accept_heartbeat_ns == 0);
    }

    pub fn handle_prepare_group_message(
        self: *Client,
        invite: *const PrepareGroup,
    ) PrepareGroupResponse {
        assert(is_valid_node_id(&invite.validator_id));
        self.metrics.received_invites += 1;

        if (!self.validate_prepare_group_message(invite)) {
            self.metrics.rejected_invites += 1;
            return .{
                .req = invite.*,
                .node_id = self.client_node_id,
                .accept = false,
            };
        }

        const v_idx = self.find_or_alloc_validator(&invite.validator_id) orelse {
            self.metrics.rejected_invites += 1;
            return .{
                .req = invite.*,
                .node_id = self.client_node_id,
                .accept = false,
            };
        };

        const accepted = self.admit_pending_invite(v_idx, invite);
        if (accepted) {
            self.metrics.accepted_invites += 1;
        } else {
            self.metrics.rejected_invites += 1;
            if (self.validators[v_idx].live_count() == 0) {
                self.validators[v_idx].active = false;
            }
        }
        assert(self.validators[v_idx].active == false or
            self.validators[v_idx].live_count() <= max_groups_per_validator);

        return .{
            .req = invite.*,
            .node_id = self.client_node_id,
            .accept = accepted,
        };
    }

    /// DIV-010: Atomically validates pending invite match, group size bounds,
    /// `peers.len == name_records.len`, `self_id ∈ peers`, no duplicate peers, and valid
    /// `MonadNameRecord` signatures BEFORE committing state or emitting primary actions.
    pub fn handle_confirm_group_message(self: *Client, confirm: *const ConfirmGroup) bool {
        assert(is_valid_node_id(&confirm.prepare.validator_id));
        assert(confirm.peers_len <= peers_in_group_max);

        const match = self.validate_confirm_group(confirm) orelse {
            self.metrics.rejected_confirms += 1;
            return false;
        };

        const v_idx = match.validator_index;
        const s_idx = match.slot_index;
        const span = match.round_span;
        const peers = confirm.peers_slice();
        const dest_members = self.slot_members_buf(v_idx, s_idx);
        @memcpy(dest_members[0..peers.len], peers);

        const slot = &self.validators[v_idx].slots[s_idx];
        slot.state = .confirmed;
        slot.members_len = confirm.peers_len;

        self.emit_confirm_actions(&confirm.prepare.validator_id, span, peers);
        self.metrics.received_confirms += 1;
        self.metrics.num_current_groups = self.current_group_count();
        assert(slot.state == .confirmed);
        return true;
    }

    pub fn handle_no_confirm_message(self: *Client, no_confirm: *const NoConfirm) void {
        assert(is_valid_node_id(&no_confirm.prepare.validator_id));
        const v_idx = self.find_validator(&no_confirm.prepare.validator_id) orelse return;
        const s_idx = self.validators[v_idx].find_pending_by_start(
            no_confirm.prepare.start_round,
        ) orelse return;

        const slot = &self.validators[v_idx].slots[s_idx];
        if (!slot.prepare.eql(&no_confirm.prepare)) return;

        slot.state = .empty;
        slot.members_len = 0;
        if (self.validators[v_idx].live_count() == 0) {
            self.validators[v_idx].active = false;
        }
        assert(slot.state == .empty);
    }

    pub fn pending_actions(self: *const Client) []const ClientAction {
        assert(self.actions_len <= self.actions_capacity);
        const out = self.actions[0..self.actions_len];
        assert(out.len == self.actions_len);
        return out;
    }

    pub fn action_peers(self: *const Client, peers_offset: u32, peers_len: u16) []const NodeId {
        const end = @as(usize, peers_offset) + @as(usize, peers_len);
        assert(end <= self.action_peers_len);
        assert(end <= self.action_peers_pool.len);
        return self.action_peers_pool[peers_offset..end];
    }

    pub fn clear_actions(self: *Client) void {
        assert(self.actions_len <= self.actions_capacity);
        self.actions_len = 0;
        self.action_peers_len = 0;
        assert(self.actions_len == 0);
    }

    pub fn current_group_count(self: *const Client) u64 {
        assert(self.validators_capacity > 0);
        var count: u64 = 0;
        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            if (!self.validators[v_idx].active) continue;
            var s_idx: u8 = 0;
            while (s_idx < max_groups_per_validator) : (s_idx += 1) {
                const slot = &self.validators[v_idx].slots[s_idx];
                if (slot.state != .confirmed) continue;
                if (slot.prepare.start_round <= self.curr_round and
                    self.curr_round < slot.prepare.end_round)
                {
                    count += 1;
                }
            }
        }
        assert(count <= @as(u64, self.validators_capacity) * max_groups_per_validator);
        return count;
    }

    pub fn pending_confirms_count(self: *const Client) u32 {
        assert(self.validators_capacity > 0);
        var count: u32 = 0;
        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            if (!self.validators[v_idx].active) continue;
            var s_idx: u8 = 0;
            while (s_idx < max_groups_per_validator) : (s_idx += 1) {
                if (self.validators[v_idx].slots[s_idx].state == .pending) {
                    count += 1;
                }
            }
        }
        assert(count <= self.validators_capacity * max_groups_per_validator);
        return count;
    }

    pub fn confirmed_groups_count(self: *const Client) u32 {
        assert(self.validators_capacity > 0);
        var count: u32 = 0;
        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            if (!self.validators[v_idx].active) continue;
            var s_idx: u8 = 0;
            while (s_idx < max_groups_per_validator) : (s_idx += 1) {
                if (self.validators[v_idx].slots[s_idx].state == .confirmed) {
                    count += 1;
                }
            }
        }
        assert(count <= self.validators_capacity * max_groups_per_validator);
        return count;
    }

    const ConfirmMatch = struct {
        validator_index: u32,
        slot_index: u8,
        round_span: RoundSpan,
    };

    fn validate_prepare_group_message(self: *const Client, invite: *const PrepareGroup) bool {
        assert(is_valid_node_id(&invite.validator_id));
        if (invite.start_round >= invite.end_round) return false;
        const span_len = invite.end_round - invite.start_round;
        if (span_len > max_accepted_round_span) return false;
        if (invite.start_round <= self.curr_round) return false;

        if (self.is_receiving_proposals()) {
            const min_start = self.curr_round +| self.config.invite_future_dist_min;
            const max_start = self.curr_round +| self.config.invite_future_dist_max;
            if (invite.start_round < min_start or invite.start_round > max_start) {
                return false;
            }
        }

        if (invite.max_group_size == 0 or invite.max_group_size > self.config.max_group_size) {
            return false;
        }

        var overlapping_validators: u32 = 0;
        var v_idx: u32 = 0;
        while (v_idx < self.validators_capacity) : (v_idx += 1) {
            const entry = &self.validators[v_idx];
            if (!entry.active) continue;
            if (!entry.has_overlap(invite.start_round, invite.end_round)) continue;
            if (entry.validator_id.eql(&invite.validator_id)) {
                return false;
            }
            overlapping_validators += 1;
        }
        assert(overlapping_validators <= self.validators_capacity);
        return overlapping_validators + 1 <= self.config.max_num_group;
    }

    fn admit_pending_invite(self: *Client, v_idx: u32, invite: *const PrepareGroup) bool {
        assert(v_idx < self.validators_capacity);
        const entry = &self.validators[v_idx];
        assert(entry.active);

        if (entry.find_empty_slot()) |empty_idx| {
            entry.slots[empty_idx] = .{
                .state = .pending,
                .prepare = invite.*,
                .members_len = 0,
            };
            return true;
        }

        const stalest_idx = entry.find_stalest_slot() orelse unreachable;
        const stalest = &entry.slots[stalest_idx];
        if (invite.end_round <= stalest.prepare.end_round) {
            return false;
        }

        if (stalest.state == .confirmed) {
            const revoked_span = RoundSpan{
                .start = stalest.prepare.start_round,
                .end = stalest.prepare.end_round,
            };
            self.push_action(.{ .revoke_group = .{
                .validator_id = entry.validator_id,
                .round_span = revoked_span,
            } });
            self.metrics.revoked_groups += 1;
        }

        entry.slots[stalest_idx] = .{
            .state = .pending,
            .prepare = invite.*,
            .members_len = 0,
        };
        self.metrics.evicted_groups += 1;
        self.metrics.num_current_groups = self.current_group_count();
        return true;
    }

    fn validate_confirm_group(self: *const Client, confirm: *const ConfirmGroup) ?ConfirmMatch {
        assert(is_valid_node_id(&confirm.prepare.validator_id));
        const span = confirm.prepare.round_span() orelse return null;
        if (confirm.prepare.start_round <= self.curr_round) return null;

        const v_idx = self.find_validator(&confirm.prepare.validator_id) orelse return null;
        const s_idx = self.validators[v_idx].find_pending_by_start(
            confirm.prepare.start_round,
        ) orelse return null;
        const slot = &self.validators[v_idx].slots[s_idx];
        if (!slot.prepare.eql(&confirm.prepare)) return null;

        if (confirm.peers_len == 0) return null;
        if (confirm.peers_len > confirm.prepare.max_group_size) return null;
        if (confirm.peers_len > self.config.max_group_size) return null;
        // DIV-010: Require exact 1:1 peers and name_records before committing anything.
        if (confirm.peers_len != confirm.name_records_len) return null;

        if (!self.validate_confirm_peers_and_records(confirm)) return null;
        assert(span.start < span.end);
        return ConfirmMatch{
            .validator_index = v_idx,
            .slot_index = s_idx,
            .round_span = span,
        };
    }

    fn validate_confirm_peers_and_records(self: *const Client, confirm: *const ConfirmGroup) bool {
        assert(confirm.peers_len > 0);
        assert(confirm.peers_len == confirm.name_records_len);
        const peers = confirm.peers_slice();
        const records = confirm.name_records_slice();
        var contains_self = false;

        var idx: u16 = 0;
        while (idx < confirm.peers_len) : (idx += 1) {
            const peer = &peers[idx];
            if (peer.eql(&self.client_node_id)) {
                contains_self = true;
            }
            var prev: u16 = 0;
            while (prev < idx) : (prev += 1) {
                if (peers[prev].eql(peer)) return false;
            }
            // DIV-010: Every MonadNameRecord must verify cryptographically against peers[idx].
            records[idx].verify(peer) catch return false;
        }
        return contains_self;
    }

    fn emit_confirm_actions(
        self: *Client,
        validator_id: *const NodeId,
        round_span: RoundSpan,
        peers: []const NodeId,
    ) void {
        assert(is_valid_node_id(validator_id));
        assert(peers.len > 0);
        const peers_len_u16: u16 = @intCast(peers.len);
        const offset = self.copy_action_peers(peers) orelse {
            self.metrics.actions_dropped += 2;
            return;
        };

        self.push_action(.{ .assign_group = .{
            .validator_id = validator_id.*,
            .round_span = round_span,
            .peers_offset = offset,
            .peers_len = peers_len_u16,
        } });
        self.push_action(.{ .update_confirm_peers = .{
            .validator_id = validator_id.*,
            .end_round = round_span.end,
            .peers_offset = offset,
            .peers_len = peers_len_u16,
        } });
    }

    fn copy_action_peers(self: *Client, peers: []const NodeId) ?u32 {
        assert(peers.len > 0);
        const need: u32 = @intCast(peers.len);
        const pool_cap: u32 = @intCast(self.action_peers_pool.len);
        if (need > pool_cap - self.action_peers_len) {
            return null;
        }
        const offset = self.action_peers_len;
        @memcpy(self.action_peers_pool[offset .. offset + need], peers);
        self.action_peers_len += need;
        assert(self.action_peers_len <= pool_cap);
        return offset;
    }

    fn push_action(self: *Client, action: ClientAction) void {
        assert(self.actions_len <= self.actions_capacity);
        if (self.actions_len >= self.actions_capacity) {
            self.metrics.actions_dropped += 1;
            return;
        }
        self.actions[self.actions_len] = action;
        self.actions_len += 1;
        assert(self.actions_len <= self.actions_capacity);
    }

    fn prune_validator(
        self: *Client,
        v_idx: u32,
        curr_round: u64,
        max_start_round: u64,
    ) void {
        assert(v_idx < self.validators_capacity);
        const entry = &self.validators[v_idx];
        assert(entry.active);

        var s_idx: u8 = 0;
        while (s_idx < max_groups_per_validator) : (s_idx += 1) {
            const slot = &entry.slots[s_idx];
            switch (slot.state) {
                .empty => {},
                .pending => {
                    if (slot.prepare.start_round <= curr_round or
                        slot.prepare.start_round > max_start_round)
                    {
                        slot.state = .empty;
                        slot.members_len = 0;
                    }
                },
                .confirmed => {
                    const expired = slot.prepare.end_round <= curr_round;
                    const far_future = slot.prepare.start_round > max_start_round;
                    if (expired or far_future) {
                        if (far_future) {
                            self.push_action(.{ .revoke_group = .{
                                .validator_id = entry.validator_id,
                                .round_span = .{
                                    .start = slot.prepare.start_round,
                                    .end = slot.prepare.end_round,
                                },
                            } });
                            self.metrics.revoked_groups += 1;
                        }
                        slot.state = .empty;
                        slot.members_len = 0;
                    }
                },
            }
        }
        if (entry.live_count() == 0) {
            entry.active = false;
        }
    }

    fn find_validator(self: *const Client, validator_id: *const NodeId) ?u32 {
        assert(is_valid_node_id(validator_id));
        var idx: u32 = 0;
        while (idx < self.validators_capacity) : (idx += 1) {
            if (self.validators[idx].active and
                self.validators[idx].validator_id.eql(validator_id))
            {
                assert(idx < self.validators_capacity);
                return idx;
            }
        }
        return null;
    }

    fn find_or_alloc_validator(self: *Client, validator_id: *const NodeId) ?u32 {
        assert(is_valid_node_id(validator_id));
        if (self.find_validator(validator_id)) |existing| {
            return existing;
        }
        var idx: u32 = 0;
        while (idx < self.validators_capacity) : (idx += 1) {
            if (!self.validators[idx].active) {
                self.validators[idx].active = true;
                self.validators[idx].validator_id = validator_id.*;
                var s_idx: u8 = 0;
                while (s_idx < max_groups_per_validator) : (s_idx += 1) {
                    self.validators[idx].slots[s_idx].state = .empty;
                    self.validators[idx].slots[s_idx].members_len = 0;
                }
                assert(self.validators[idx].live_count() == 0);
                return idx;
            }
        }
        return null;
    }

    fn slot_members_buf(self: *Client, v_idx: u32, s_idx: u8) []NodeId {
        assert(v_idx < self.validators_capacity);
        assert(s_idx < max_groups_per_validator);
        const stride: usize = self.config.max_group_size;
        const flat_slot = @as(usize, v_idx) * @as(usize, max_groups_per_validator) +
            @as(usize, s_idx);
        const start = flat_slot * stride;
        assert(start + stride <= self.group_members_pool.len);
        return self.group_members_pool[start .. start + stride];
    }
};

fn is_valid_node_id(node_id: *const NodeId) bool {
    const valid = node_id.compressed.len == crypto.compressed_public_key_bytes and
        (node_id.compressed[0] == 0x02 or node_id.compressed[0] == 0x03);
    assert(node_id.compressed.len == 33);
    assert(valid == (node_id.compressed[0] == 0x02 or node_id.compressed[0] == 0x03));
    return valid;
}

fn contains_node_id(slice: []const NodeId, target: *const NodeId) bool {
    assert(is_valid_node_id(target));
    const result = find_node_index(slice, target) != null;
    assert(result == (find_node_index(slice, target) != null));
    return result;
}

fn find_node_index(slice: []const NodeId, target: *const NodeId) ?u32 {
    assert(is_valid_node_id(target));
    assert(slice.len <= std.math.maxInt(u32));
    var idx: u32 = 0;
    const len: u32 = @intCast(slice.len);
    while (idx < len) : (idx += 1) {
        if (slice[idx].eql(target)) {
            return idx;
        }
    }
    return null;
}

fn shuffle_node_ids(slice: []NodeId, prng: *stdx.Prng) void {
    assert(slice.len <= std.math.maxInt(u32));
    if (slice.len <= 1) return;
    var i: u32 = @intCast(slice.len - 1);
    while (i > 0) : (i -= 1) {
        const j = prng.int_inclusive(u32, i);
        assert(j <= i);
        const tmp = slice[i];
        slice[i] = slice[j];
        slice[j] = tmp;
    }
}

comptime {
    comptime_assert(max_groups_per_validator == 16);
    comptime_assert(max_accepted_round_span == 960);
    comptime_assert(pending_scores_groups_max == 2);
}

test {
    _ = group_message;
}

fn make_signed_record(
    kp: *const crypto.KeyPair,
    last_octet: u8,
    port: u16,
    seq: u64,
) !MonadNameRecord {
    assert(port > 0);
    assert(port <= std.math.maxInt(u16) - 2);
    const rec = try NameRecord.init(.{
        .ip = .{ 45, 22, 13, last_octet },
        .tcp_port = port,
        .udp_port = port,
        .authenticated_udp_port = port + 1,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = seq,
        .revision = 0,
    });
    return MonadNameRecord.sign(&rec, kp);
}

test "publisher and client full invite, confirm, no-confirm, and participation scores lifecycle" {
    var prng = stdx.Prng.from_seed(0x5EC0);
    const val_kp = crypto.KeyPair.generate(&prng);
    const fn1_kp = crypto.KeyPair.generate(&prng);
    const fn2_kp = crypto.KeyPair.generate(&prng);
    const fn3_kp = crypto.KeyPair.generate(&prng);

    const fn1_rec = try make_signed_record(&fn1_kp, 1, 9000, 1);
    const fn2_rec = try make_signed_record(&fn2_kp, 2, 9010, 1);
    const fn3_rec = try make_signed_record(&fn3_kp, 3, 9020, 1);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });

    var backing: [1024 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var pub_fsm: Publisher = undefined;
    try pub_fsm.init(gpa, &.{
        .validator_node_id = val_kp.public_key,
        .config = .{
            .max_group_size = 2,
            .round_span = 10,
            .invite_lookahead = 20,
            .max_invite_wait = 2,
            .deadline_round_dist = 3,
            .init_empty_round_span = 10,
        },
        .prioritized_full_nodes = &.{ fn1_kp.public_key, fn2_kp.public_key },
        .schedule_capacity = 8,
        .candidates_capacity = 8,
        .name_records_capacity = 8,
        .clock = &clock,
        .prng_seed = 42,
    });

    var clt1: Client = undefined;
    try clt1.init(gpa, &.{
        .client_node_id = fn1_kp.public_key,
        .config = .{
            .max_num_group = 3,
            .max_group_size = 4,
            .invite_future_dist_min = 1,
            .invite_future_dist_max = 100,
            .invite_accept_heartbeat_ns = 10 * std.time.ns_per_s,
        },
        .validators_capacity = 8,
        .actions_capacity = 32,
        .clock = &clock,
    });

    var clt2: Client = undefined;
    try clt2.init(gpa, &.{
        .client_node_id = fn2_kp.public_key,
        .config = .{
            .max_num_group = 3,
            .max_group_size = 4,
            .invite_future_dist_min = 1,
            .invite_future_dist_max = 100,
            .invite_accept_heartbeat_ns = 10 * std.time.ns_per_s,
        },
        .validators_capacity = 8,
        .actions_capacity = 32,
        .clock = &clock,
    });

    const msg_scratch = try gpa.create(FullNodesGroupMessage);
    static_alloc.seal();
    try std.testing.expect(static_alloc.is_sealed());

    // Register peer discovery candidates and signed name records under sealed allocator.
    pub_fsm.upsert_peer_disc_full_nodes(&.{fn3_kp.public_key});
    try std.testing.expect(pub_fsm.upsert_peer_name_record(&fn1_kp.public_key, &fn1_rec));
    try std.testing.expect(pub_fsm.upsert_peer_name_record(&fn2_kp.public_key, &fn2_rec));
    try std.testing.expect(pub_fsm.upsert_peer_name_record(&fn3_kp.public_key, &fn3_rec));

    // Round 0: publisher starts inactive [0, 10) and invites prioritized fn1 & fn2 for [10, 20).
    const step0 = pub_fsm.enter_round(1, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step0 == .prepare_group);
    const prep = step0.prepare_group.message;
    try std.testing.expectEqual(@as(u64, 10), prep.start_round);
    try std.testing.expectEqual(@as(u64, 20), prep.end_round);
    try std.testing.expectEqual(@as(usize, 2), step0.prepare_group.recipients.len);

    // Non-monotonic round (0 again) is gracefully ignored.
    try std.testing.expect(pub_fsm.enter_round(1, 0) == null);
    try std.testing.expectEqual(@as(u64, 1), pub_fsm.metrics.non_monotonic_rounds_ignored);

    // fn1 accepts immediately; fn2 waits so round 2 invites fn3 too.
    const resp1 = clt1.handle_prepare_group_message(&prep);
    try std.testing.expect(resp1.accept);
    msg_scratch.* = .{ .prepare_group_response = resp1 };
    try std.testing.expect(pub_fsm.on_candidate_response(msg_scratch) == null);

    // Round 2: max_invite_wait elapsed, only 1 accepted -> invites fn3.
    const step2 = pub_fsm.enter_round(1, 2) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step2 == .prepare_group);
    try std.testing.expectEqual(@as(usize, 1), step2.prepare_group.recipients.len);
    try std.testing.expect(step2.prepare_group.recipients[0].eql(&fn3_kp.public_key));

    // fn2 accepts -> group now has 2/2 accepted.
    const resp2 = clt2.handle_prepare_group_message(&prep);
    try std.testing.expect(resp2.accept);
    msg_scratch.* = .{ .prepare_group_response = resp2 };
    try std.testing.expect(pub_fsm.on_candidate_response(msg_scratch) == null);

    // Late acceptance from fn3 after group is full -> publisher emits NoConfirm(group_full).
    msg_scratch.* = .{ .prepare_group_response = .{
        .req = prep,
        .node_id = fn3_kp.public_key,
        .accept = true,
    } };
    const no_conf_out = pub_fsm.on_candidate_response(msg_scratch) orelse
        return error.TestUnexpectedResult;
    try std.testing.expect(no_conf_out.recipient.eql(&fn3_kp.public_key));
    try std.testing.expectEqual(NoConfirmReason.group_full, no_conf_out.no_confirm.reason);

    // Round 4: next_invite_tp reached and group full -> locks & emits ConfirmGroup with records.
    const step4 = pub_fsm.enter_round(1, 4) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step4 == .confirm_group);
    const confirm = step4.confirm_group.message;
    try std.testing.expectEqual(@as(u16, 2), confirm.peers_len);
    try std.testing.expectEqual(@as(u16, 2), confirm.name_records_len);

    // Both clients validate and commit ConfirmGroup cleanly.
    try std.testing.expect(clt1.handle_confirm_group_message(confirm));
    try std.testing.expect(clt2.handle_confirm_group_message(confirm));
    try std.testing.expectEqual(@as(u32, 1), clt1.confirmed_groups_count());
    try std.testing.expectEqual(@as(usize, 2), clt1.pending_actions().len);
    try std.testing.expect(clt1.pending_actions()[0] == .assign_group);

    // Enter round 10: group [10, 20) becomes active and registers PendingGroupScores.
    _ = pub_fsm.enter_round(1, 10);
    const active_members = pub_fsm.current_raptorcast_group() orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), active_members.len);
    try std.testing.expectEqual(@as(u8, 1), pub_fsm.pending_scores_count());

    // fn1 submits a valid ParticipationReport scoring fn2 = 95.
    const span = try RoundSpan.init(10, 20);
    msg_scratch.* = .{ .participation_report = undefined };
    PeerParticipationReport.init_empty(
        &msg_scratch.participation_report,
        &fn1_kp.public_key,
        &val_kp.public_key,
        span,
    );
    const score_entry = try PeerParticipation.init(&fn2_kp.public_key, 95);
    try msg_scratch.participation_report.push_score(&score_entry);
    try std.testing.expect(pub_fsm.on_candidate_response(msg_scratch) == null);
    try std.testing.expectEqual(@as(u64, 1), pub_fsm.metrics.reports_accepted);

    const scores = pub_fsm.peer_scores_for_span(span, &fn2_kp.public_key) orelse
        return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 1), scores.len);
    try std.testing.expectEqual(@as(u8, 95), scores[0]);

    // Duplicate report from fn1 is rejected.
    try std.testing.expect(pub_fsm.on_candidate_response(msg_scratch) == null);
    try std.testing.expectEqual(@as(u64, 1), pub_fsm.metrics.reports_rejected);
}

test "client cold start, 16-group eviction with revocation, DIV-010 atomic confirm, and DIV-011" {
    var prng = stdx.Prng.from_seed(0xD110);
    const self_kp = crypto.KeyPair.generate(&prng);
    const peer_kp = crypto.KeyPair.generate(&prng);
    const val1_kp = crypto.KeyPair.generate(&prng);
    const val2_kp = crypto.KeyPair.generate(&prng);
    const old_val_kp = crypto.KeyPair.generate(&prng);

    const self_rec = try make_signed_record(&self_kp, 10, 8000, 1);
    const peer_rec = try make_signed_record(&peer_kp, 11, 8010, 1);

    var clock = stdx.Clock.init(.{
        .unix_ts_ms = 1_700_000_000_000,
        .monotonic_ns = 0,
    });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var clt: Client = undefined;
    try clt.init(gpa, &.{
        .client_node_id = self_kp.public_key,
        .config = .{
            .max_num_group = 3,
            .max_group_size = 4,
            .invite_future_dist_min = 2,
            .invite_future_dist_max = 50,
            .invite_accept_heartbeat_ns = 10 * std.time.ns_per_s,
        },
        .validators_capacity = 8,
        .actions_capacity = 128,
        .clock = &clock,
    });
    const confirm = try gpa.create(ConfirmGroup);
    const auth_msg = try gpa.create(FullNodesGroupMessage);
    static_alloc.seal();

    // Cold-start bypasses future distance window: accept and confirm 16 disjoint far-future groups.
    try std.testing.expect(!clt.is_receiving_proposals());
    var k: u64 = 0;
    while (k < max_groups_per_validator) : (k += 1) {
        const prep = PrepareGroup{
            .validator_id = val1_kp.public_key,
            .max_group_size = 2,
            .start_round = 1_000 + 2 * k,
            .end_round = 1_001 + 2 * k,
        };
        try std.testing.expect(clt.handle_prepare_group_message(&prep).accept);
        ConfirmGroup.init_empty(confirm, &prep);
        try confirm.push_peer(&self_kp.public_key);
        try confirm.push_peer(&peer_kp.public_key);
        try confirm.push_name_record(&self_rec);
        try confirm.push_name_record(&peer_rec);
        try std.testing.expect(clt.handle_confirm_group_message(confirm));
    }
    try std.testing.expectEqual(@as(u32, max_groups_per_validator), clt.confirmed_groups_count());
    clt.clear_actions();

    // Staler invite than all 16 confirmed groups is rejected without eviction.
    const stale_prep = PrepareGroup{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 900,
        .end_round = 901,
    };
    try std.testing.expect(!clt.handle_prepare_group_message(&stale_prep).accept);
    try std.testing.expectEqual(@as(usize, 0), clt.pending_actions().len);

    // Fresher 17th invite evicts the stalest confirmed group [1000, 1001) and emits revoke_group!
    const fresh_prep = PrepareGroup{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 2_000,
        .end_round = 2_001,
    };
    try std.testing.expect(clt.handle_prepare_group_message(&fresh_prep).accept);
    try std.testing.expectEqual(@as(u64, 1), clt.metrics.evicted_groups);
    try std.testing.expectEqual(@as(u64, 1), clt.metrics.revoked_groups);
    try std.testing.expectEqual(@as(usize, 1), clt.pending_actions().len);
    try std.testing.expect(clt.pending_actions()[0] == .revoke_group);
    try std.testing.expectEqual(
        @as(u64, 1_000),
        clt.pending_actions()[0].revoke_group.round_span.start,
    );
    clt.clear_actions();

    // DIV-010: ConfirmGroup with mismatched name_records.len is rejected atomically (no commit,
    // no actions emitted, pending invite preserved).
    ConfirmGroup.init_empty(confirm, &fresh_prep);
    try confirm.push_peer(&self_kp.public_key);
    try confirm.push_peer(&peer_kp.public_key);
    try confirm.push_name_record(&self_rec);
    try std.testing.expect(!clt.handle_confirm_group_message(confirm));
    try std.testing.expectEqual(@as(u32, 1), clt.pending_confirms_count());
    try std.testing.expectEqual(@as(usize, 0), clt.pending_actions().len);

    // DIV-010: ConfirmGroup with swapped/wrong signer record is also rejected atomically.
    ConfirmGroup.init_empty(confirm, &fresh_prep);
    try confirm.push_peer(&self_kp.public_key);
    try confirm.push_peer(&peer_kp.public_key);
    try confirm.push_name_record(&peer_rec);
    try confirm.push_name_record(&self_rec);
    try std.testing.expect(!clt.handle_confirm_group_message(confirm));
    try std.testing.expectEqual(@as(u32, 1), clt.pending_confirms_count());
    try std.testing.expectEqual(@as(usize, 0), clt.pending_actions().len);

    // Enter round 10: activates heartbeat window and prunes far-future cold-start leftovers.
    clt.enter_round(5, 10);
    try std.testing.expect(clt.is_receiving_proposals());
    try std.testing.expectEqual(@as(u32, 0), clt.pending_confirms_count());
    try std.testing.expectEqual(@as(u32, 0), clt.confirmed_groups_count());

    // Outside [12, 60] is rejected while receiving proposals.
    const too_far = PrepareGroup{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 80,
        .end_round = 90,
    };
    try std.testing.expect(!clt.handle_prepare_group_message(&too_far).accept);

    // Advancing clock past invite_accept_heartbeat_ns restores cold-start acceptance.
    clock.advance_ms(10_000);
    try std.testing.expect(!clt.is_receiving_proposals());
    try std.testing.expect(clt.handle_prepare_group_message(&too_far).accept);

    // NoConfirm releases the pending slot cleanly.
    clt.handle_no_confirm_message(&.{ .prepare = too_far, .reason = .group_full });
    try std.testing.expectEqual(@as(u32, 0), clt.pending_confirms_count());

    // DIV-011: authorize_group_message_sender accepts current_epoch (5) AND current_epoch + 1 (6),
    // while rejecting stale epoch (4) and spoofed validator_id.
    const epoch_sets = [_]EpochValidators{
        .{ .epoch = 4, .validators = &.{old_val_kp.public_key} },
        .{ .epoch = 5, .validators = &.{val1_kp.public_key} },
        .{ .epoch = 6, .validators = &.{val2_kp.public_key} },
    };
    auth_msg.* = .{ .prepare_group = .{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 20,
        .end_round = 30,
    } };
    try std.testing.expect(authorize_group_message_sender(
        &val1_kp.public_key,
        auth_msg,
        5,
        &epoch_sets,
    ));
    auth_msg.* = .{ .prepare_group = .{
        .validator_id = val2_kp.public_key,
        .max_group_size = 2,
        .start_round = 20,
        .end_round = 30,
    } };
    try std.testing.expect(authorize_group_message_sender(
        &val2_kp.public_key,
        auth_msg,
        5,
        &epoch_sets,
    ));
    // Spoofed sender (val1 sending message claiming val2) rejected.
    try std.testing.expect(!authorize_group_message_sender(
        &val1_kp.public_key,
        auth_msg,
        5,
        &epoch_sets,
    ));
    // Old epoch (4) validator rejected.
    auth_msg.* = .{ .prepare_group = .{
        .validator_id = old_val_kp.public_key,
        .max_group_size = 2,
        .start_round = 20,
        .end_round = 30,
    } };
    try std.testing.expect(!authorize_group_message_sender(
        &old_val_kp.public_key,
        auth_msg,
        5,
        &epoch_sets,
    ));
}

test "publisher deadline lock, round gap fallback, and 2-group PendingGroupScores eviction" {
    var prng = stdx.Prng.from_seed(0xBEEF);
    const val_kp = crypto.KeyPair.generate(&prng);
    const fn1_kp = crypto.KeyPair.generate(&prng);
    const fn2_kp = crypto.KeyPair.generate(&prng);
    const outsider_kp = crypto.KeyPair.generate(&prng);

    var clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 0 });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var pub_fsm: Publisher = undefined;
    try pub_fsm.init(gpa, &.{
        .validator_node_id = val_kp.public_key,
        .config = .{
            .max_group_size = 2,
            .round_span = 10,
            .invite_lookahead = 10,
            .max_invite_wait = 2,
            .deadline_round_dist = 3,
            .init_empty_round_span = 6,
        },
        .prioritized_full_nodes = &.{ fn1_kp.public_key, fn2_kp.public_key },
        .schedule_capacity = 8,
        .candidates_capacity = 8,
        .name_records_capacity = 8,
        .clock = &clock,
        .prng_seed = 77,
    });
    const msg = try gpa.create(FullNodesGroupMessage);
    static_alloc.seal();

    const rec1 = try make_signed_record(&fn1_kp, 11, 8100, 1);
    const rec2 = try make_signed_record(&fn2_kp, 12, 8200, 1);
    try std.testing.expect(pub_fsm.upsert_peer_name_record(&fn1_kp.public_key, &rec1));
    try std.testing.expect(pub_fsm.upsert_peer_name_record(&fn2_kp.public_key, &rec2));

    // Form 3 consecutive active groups: [6, 16), [16, 26), [26, 36).
    const step0 = pub_fsm.enter_round(1, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step0 == .prepare_group);
    const prep1 = step0.prepare_group.message;
    try std.testing.expectEqual(@as(u64, 6), prep1.start_round);

    // Only fn1 accepts; at round 3 (3 + deadline 3 >= 6), deadline locks with 1 member!
    msg.* = .{ .prepare_group_response = .{
        .req = prep1,
        .node_id = fn1_kp.public_key,
        .accept = true,
    } };
    try std.testing.expect(pub_fsm.on_candidate_response(msg) == null);
    const lock1 = pub_fsm.enter_round(1, 3) orelse return error.TestUnexpectedResult;
    try std.testing.expect(lock1 == .confirm_group);
    try std.testing.expectEqual(@as(u16, 1), lock1.confirm_group.message.peers_len);

    // Group 1 [6, 16) activates; group 2 [16, 26) scheduled on round 7.
    _ = pub_fsm.enter_round(1, 6);
    try std.testing.expectEqual(@as(u8, 1), pub_fsm.pending_scores_count());
    const step7 = pub_fsm.enter_round(1, 7) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step7 == .prepare_group);
    const prep2 = step7.prepare_group.message;
    msg.* = .{ .prepare_group_response = .{
        .req = prep2,
        .node_id = fn1_kp.public_key,
        .accept = true,
    } };
    _ = pub_fsm.on_candidate_response(msg);
    msg.* = .{ .prepare_group_response = .{
        .req = prep2,
        .node_id = fn2_kp.public_key,
        .accept = true,
    } };
    _ = pub_fsm.on_candidate_response(msg);
    const lock2 = pub_fsm.enter_round(1, 9) orelse return error.TestUnexpectedResult;
    try std.testing.expect(lock2 == .confirm_group);
    try std.testing.expectEqual(@as(u16, 2), lock2.confirm_group.message.peers_len);

    // Group 2 [16, 26) activates -> 2 PendingGroupScores tracked.
    _ = pub_fsm.enter_round(1, 16);
    try std.testing.expectEqual(@as(u8, 2), pub_fsm.pending_scores_count());

    // ParticipationReport negative space: self-scoring and non-member reporter rejected.
    const span2 = try RoundSpan.init(16, 26);
    msg.* = .{ .participation_report = undefined };
    PeerParticipationReport.init_empty(
        &msg.participation_report,
        &fn1_kp.public_key,
        &val_kp.public_key,
        span2,
    );
    const self_score = try PeerParticipation.init(&fn1_kp.public_key, 100);
    try msg.participation_report.push_score(&self_score);
    _ = pub_fsm.on_candidate_response(msg);
    try std.testing.expectEqual(@as(u64, 1), pub_fsm.metrics.reports_rejected);

    PeerParticipationReport.init_empty(
        &msg.participation_report,
        &outsider_kp.public_key,
        &val_kp.public_key,
        span2,
    );
    const outsider_score = try PeerParticipation.init(&fn2_kp.public_key, 90);
    try msg.participation_report.push_score(&outsider_score);
    _ = pub_fsm.on_candidate_response(msg);
    try std.testing.expectEqual(@as(u64, 2), pub_fsm.metrics.reports_rejected);

    // Schedule and activate group 3 [26, 36) -> evicts group 1 [6, 16) from PendingGroupScores.
    const step17 = pub_fsm.enter_round(1, 17) orelse return error.TestUnexpectedResult;
    try std.testing.expect(step17 == .prepare_group);
    const prep3 = step17.prepare_group.message;
    msg.* = .{ .prepare_group_response = .{
        .req = prep3,
        .node_id = fn1_kp.public_key,
        .accept = true,
    } };
    _ = pub_fsm.on_candidate_response(msg);
    _ = pub_fsm.enter_round(1, 23);
    _ = pub_fsm.enter_round(1, 26);
    try std.testing.expectEqual(@as(u8, 2), pub_fsm.pending_scores_count());
    const span1 = try RoundSpan.init(6, 16);
    try std.testing.expect(pub_fsm.peer_scores_for_span(span1, &fn1_kp.public_key) == null);

    // Round gap past all scheduled groups falls back to inactive cleanly.
    _ = pub_fsm.enter_round(1, 500);
    try std.testing.expect(pub_fsm.current_raptorcast_group() == null);
    try std.testing.expectEqual(
        CurrentGroupTag.inactive,
        std.meta.activeTag(pub_fsm.current_group()),
    );
}

test "client invite bounds, overlap rules, DIV-010 edge rejections, and DIV-011 messages" {
    var prng = stdx.Prng.from_seed(0xCAFE);
    const self_kp = crypto.KeyPair.generate(&prng);
    const peer_kp = crypto.KeyPair.generate(&prng);
    const val1_kp = crypto.KeyPair.generate(&prng);
    const val2_kp = crypto.KeyPair.generate(&prng);
    const val3_kp = crypto.KeyPair.generate(&prng);

    const self_rec = try make_signed_record(&self_kp, 20, 8100, 1);
    const peer_rec = try make_signed_record(&peer_kp, 21, 8110, 1);

    var clock = stdx.Clock.init(.{ .unix_ts_ms = 1_700_000_000_000, .monotonic_ns = 0 });
    var backing: [512 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();

    var clt: Client = undefined;
    try clt.init(gpa, &.{
        .client_node_id = self_kp.public_key,
        .config = .{
            .max_num_group = 2,
            .max_group_size = 2,
            .invite_future_dist_min = 1,
            .invite_future_dist_max = 600,
            .invite_accept_heartbeat_ns = 10 * std.time.ns_per_s,
        },
        .validators_capacity = 8,
        .actions_capacity = 32,
        .clock = &clock,
    });
    const confirm = try gpa.create(ConfirmGroup);
    const auth_msg = try gpa.create(FullNodesGroupMessage);
    static_alloc.seal();

    clt.enter_round(2, 100);
    // Non-monotonic enter_round (100 and 99) gracefully ignored.
    clt.enter_round(2, 100);
    clt.enter_round(2, 99);
    try std.testing.expectEqual(@as(u64, 2), clt.metrics.non_monotonic_rounds_ignored);

    // Invalid spans (empty, reversed, > 960) and oversized max_group_size rejected.
    try std.testing.expect(!clt.handle_prepare_group_message(&.{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 110,
        .end_round = 110,
    }).accept);
    try std.testing.expect(!clt.handle_prepare_group_message(&.{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 110,
        .end_round = 110 + max_accepted_round_span + 1,
    }).accept);
    try std.testing.expect(!clt.handle_prepare_group_message(&.{
        .validator_id = val1_kp.public_key,
        .max_group_size = 3,
        .start_round = 110,
        .end_round = 120,
    }).accept);

    // Back-to-back touching spans from val1 occupy only 1 of max_num_group = 2 slots;
    // overlapping same-validator span is rejected.
    const v1_a = PrepareGroup{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 150,
        .end_round = 200,
    };
    const v1_b = PrepareGroup{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 200,
        .end_round = 250,
    };
    try std.testing.expect(clt.handle_prepare_group_message(&v1_a).accept);
    try std.testing.expect(clt.handle_prepare_group_message(&v1_b).accept);
    try std.testing.expect(!clt.handle_prepare_group_message(&.{
        .validator_id = val1_kp.public_key,
        .max_group_size = 2,
        .start_round = 190,
        .end_round = 210,
    }).accept);

    // val2 fits across [160, 240), val3 is rejected because max_num_group == 2.
    try std.testing.expect(clt.handle_prepare_group_message(&.{
        .validator_id = val2_kp.public_key,
        .max_group_size = 2,
        .start_round = 160,
        .end_round = 240,
    }).accept);
    try std.testing.expect(!clt.handle_prepare_group_message(&.{
        .validator_id = val3_kp.public_key,
        .max_group_size = 2,
        .start_round = 170,
        .end_round = 230,
    }).accept);

    // DIV-010: ConfirmGroup without self_id or with tampered signature is rejected atomically.
    ConfirmGroup.init_empty(confirm, &v1_a);
    try confirm.push_peer(&peer_kp.public_key);
    try confirm.push_name_record(&peer_rec);
    try std.testing.expect(!clt.handle_confirm_group_message(confirm));

    var bad_self_rec = self_rec;
    bad_self_rec.name_record.seq += 1;
    ConfirmGroup.init_empty(confirm, &v1_a);
    try confirm.push_peer(&self_kp.public_key);
    try confirm.push_peer(&peer_kp.public_key);
    try confirm.push_name_record(&bad_self_rec);
    try confirm.push_name_record(&peer_rec);
    try std.testing.expect(!clt.handle_confirm_group_message(confirm));
    try std.testing.expectEqual(@as(usize, 0), clt.pending_actions().len);

    // DIV-011: ConfirmGroup / NoConfirm authorized for next-epoch validator; responses & reports
    // authorized by matching sender identity without requiring validator membership.
    const epoch_sets = [_]EpochValidators{
        .{ .epoch = 2, .validators = &.{val1_kp.public_key} },
        .{ .epoch = 3, .validators = &.{val2_kp.public_key} },
    };
    auth_msg.* = .{ .no_confirm = .{
        .prepare = .{
            .validator_id = val2_kp.public_key,
            .max_group_size = 2,
            .start_round = 160,
            .end_round = 240,
        },
        .reason = .group_full,
    } };
    try std.testing.expect(authorize_group_message_sender(
        &val2_kp.public_key,
        auth_msg,
        2,
        &epoch_sets,
    ));
    auth_msg.* = .{ .prepare_group_response = .{
        .req = v1_a,
        .node_id = self_kp.public_key,
        .accept = true,
    } };
    try std.testing.expect(authorize_group_message_sender(
        &self_kp.public_key,
        auth_msg,
        2,
        &epoch_sets,
    ));
    try std.testing.expect(!authorize_group_message_sender(
        &peer_kp.public_key,
        auth_msg,
        2,
        &epoch_sets,
    ));
}
