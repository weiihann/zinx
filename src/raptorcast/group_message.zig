const std = @import("std");
const stdx = @import("stdx");
const rlp = @import("rlp");
const crypto = @import("crypto");
const peer_discovery = @import("peer_discovery");

const assert = stdx.assert;
const comptime_assert = stdx.comptime_assert;

pub const NodeId = peer_discovery.NodeId;
pub const NameRecord = peer_discovery.NameRecord;
pub const MonadNameRecord = peer_discovery.MonadNameRecord;

pub const group_message_version: u16 = 1;
pub const peers_in_group_max: u16 = 500;
pub const participation_score_max: u64 = 100;
pub const group_message_rlp_bytes_max: u32 = 160 * 1024;

pub const MessageTag = enum(u8) {
    prepare_group = 1,
    prepare_group_response = 2,
    confirm_group = 3,
    no_confirm = 4,
    participation_report = 5,

    pub fn from_u8(raw: u8) ?MessageTag {
        const result: ?MessageTag = switch (raw) {
            1 => .prepare_group,
            2 => .prepare_group_response,
            3 => .confirm_group,
            4 => .no_confirm,
            5 => .participation_report,
            else => null,
        };
        if (result) |tag| assert(@intFromEnum(tag) == raw);
        if (result == null) assert(raw == 0 or raw > 5);
        return result;
    }
};

pub const NoConfirmReason = enum(u8) {
    group_full = 1,

    pub fn from_u8(raw: u8) ?NoConfirmReason {
        const result: ?NoConfirmReason = switch (raw) {
            1 => .group_full,
            else => null,
        };
        if (result) |reason| assert(@intFromEnum(reason) == raw);
        if (result == null) assert(raw != 1);
        return result;
    }

    pub fn payload_len(self: NoConfirmReason) u32 {
        const raw: u8 = @intFromEnum(self);
        assert(raw == 1);
        const total = rlp.u64_encoded_len(raw);
        assert(total == 1);
        return total;
    }

    pub fn encoded_len(self: NoConfirmReason) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total == 2);
        return total;
    }

    pub fn encode(self: NoConfirmReason, enc: *rlp.Encoder) rlp.RlpError!void {
        const start = enc.offset;
        const raw: u8 = @intFromEnum(self);
        assert(raw == 1);
        try enc.encode_list_header(self.payload_len());
        try enc.encode_u64(raw);
        assert(enc.offset - start == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!NoConfirmReason {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const raw = try list.decode_u8();
        const reason = NoConfirmReason.from_u8(raw) orelse return error.UnknownNoConfirmReason;
        try list.expect_eof();
        assert(@intFromEnum(reason) == raw);
        return reason;
    }
};

pub const Error = peer_discovery.NameRecordError || error{
    UnsupportedVersion,
    UnknownMessageTag,
    UnknownNoConfirmReason,
    InvalidNodeId,
    InvalidRoundSpan,
    TooManyPeersInGroup,
    ParticipationScoreOutOfRange,
};

/// Non-empty half-open round interval `[start, end)`.
pub const RoundSpan = struct {
    start: u64,
    end: u64,

    pub fn init(start: u64, end: u64) Error!RoundSpan {
        if (start >= end) {
            return error.InvalidRoundSpan;
        }
        const span = RoundSpan{
            .start = start,
            .end = end,
        };
        assert(span.start < span.end);
        assert(span.end - span.start >= 1);
        return span;
    }

    pub fn len(self: RoundSpan) u64 {
        assert(self.start < self.end);
        const count = self.end - self.start;
        assert(count >= 1);
        return count;
    }

    pub fn contains(self: RoundSpan, round: u64) bool {
        assert(self.start < self.end);
        const result = self.start <= round and round < self.end;
        assert(result == (round >= self.start and round < self.end));
        return result;
    }

    pub fn overlaps(self: RoundSpan, other: RoundSpan) bool {
        assert(self.start < self.end);
        assert(other.start < other.end);
        return self.start < other.end and other.start < self.end;
    }

    pub fn eql(self: RoundSpan, other: RoundSpan) bool {
        assert(self.start < self.end);
        assert(other.start < other.end);
        return self.start == other.start and self.end == other.end;
    }

    pub fn payload_len(self: RoundSpan) u32 {
        assert(self.start < self.end);
        const total = rlp.u64_encoded_len(self.start) + rlp.u64_encoded_len(self.end);
        assert(total >= 2);
        assert(total <= 18);
        return total;
    }

    pub fn encoded_len(self: RoundSpan) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 19);
        return total;
    }

    pub fn encode(self: RoundSpan, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.start < self.end);
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try enc.encode_u64(self.start);
        try enc.encode_u64(self.end);
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!RoundSpan {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const start = try list.decode_u64();
        const end = try list.decode_u64();
        try list.expect_eof();
        const span = try RoundSpan.init(start, end);
        assert(span.start < span.end);
        return span;
    }
};

pub const PrepareGroup = struct {
    validator_id: NodeId,
    max_group_size: u64,
    start_round: u64,
    end_round: u64,

    pub fn eql(self: *const PrepareGroup, other: *const PrepareGroup) bool {
        assert(is_valid_node_id(&self.validator_id));
        assert(is_valid_node_id(&other.validator_id));
        return self.validator_id.eql(&other.validator_id) and
            self.max_group_size == other.max_group_size and
            self.start_round == other.start_round and
            self.end_round == other.end_round;
    }

    pub fn round_span(self: *const PrepareGroup) ?RoundSpan {
        assert(is_valid_node_id(&self.validator_id));
        if (self.start_round >= self.end_round) {
            return null;
        }
        const span = RoundSpan{
            .start = self.start_round,
            .end = self.end_round,
        };
        assert(span.start < span.end);
        return span;
    }

    pub fn payload_len(self: *const PrepareGroup) u32 {
        assert(is_valid_node_id(&self.validator_id));
        const compressed = self.validator_id.to_compressed();
        const total = rlp.bytes_encoded_len(&compressed) +
            rlp.u64_encoded_len(self.max_group_size) +
            rlp.u64_encoded_len(self.start_round) +
            rlp.u64_encoded_len(self.end_round);
        assert(total >= 37);
        assert(total <= 61);
        return total;
    }

    pub fn encoded_len(self: *const PrepareGroup) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 63);
        return total;
    }

    pub fn encode(self: *const PrepareGroup, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(is_valid_node_id(&self.validator_id));
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try encode_node_id(&self.validator_id, enc);
        try enc.encode_u64(self.max_group_size);
        try enc.encode_u64(self.start_round);
        try enc.encode_u64(self.end_round);
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!PrepareGroup {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const validator_id = try decode_node_id(&list);
        const max_group_size = try list.decode_u64();
        const start_round = try list.decode_u64();
        const end_round = try list.decode_u64();
        try list.expect_eof();

        const result = PrepareGroup{
            .validator_id = validator_id,
            .max_group_size = max_group_size,
            .start_round = start_round,
            .end_round = end_round,
        };
        assert(is_valid_node_id(&result.validator_id));
        return result;
    }
};

pub const PrepareGroupResponse = struct {
    req: PrepareGroup,
    node_id: NodeId,
    accept: bool,

    pub fn eql(self: *const PrepareGroupResponse, other: *const PrepareGroupResponse) bool {
        assert(is_valid_node_id(&self.node_id));
        assert(is_valid_node_id(&other.node_id));
        return self.req.eql(&other.req) and
            self.node_id.eql(&other.node_id) and
            self.accept == other.accept;
    }

    pub fn payload_len(self: *const PrepareGroupResponse) u32 {
        assert(is_valid_node_id(&self.node_id));
        const compressed = self.node_id.to_compressed();
        const total = self.req.encoded_len() + rlp.bytes_encoded_len(&compressed) + 1;
        assert(total >= 73);
        assert(total <= 98);
        return total;
    }

    pub fn encoded_len(self: *const PrepareGroupResponse) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 100);
        return total;
    }

    pub fn encode(self: *const PrepareGroupResponse, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(is_valid_node_id(&self.node_id));
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try self.req.encode(enc);
        try encode_node_id(&self.node_id, enc);
        try enc.encode_bool(self.accept);
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!PrepareGroupResponse {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const req = try PrepareGroup.decode(&list);
        const node_id = try decode_node_id(&list);
        const accept = try list.decode_bool();
        try list.expect_eof();

        const result = PrepareGroupResponse{
            .req = req,
            .node_id = node_id,
            .accept = accept,
        };
        assert(is_valid_node_id(&result.node_id));
        return result;
    }
};

pub const ConfirmGroup = struct {
    prepare: PrepareGroup,
    peers: [peers_in_group_max]NodeId,
    peers_len: u16,
    name_records: [peers_in_group_max]MonadNameRecord,
    name_records_len: u16,

    pub fn init_empty(out: *ConfirmGroup, prepare: *const PrepareGroup) void {
        assert(is_valid_node_id(&prepare.validator_id));
        out.prepare = prepare.*;
        out.peers_len = 0;
        out.name_records_len = 0;
        assert(out.peers_len == 0);
        assert(out.name_records_len == 0);
    }

    pub fn push_peer(self: *ConfirmGroup, peer: *const NodeId) Error!void {
        assert(is_valid_node_id(peer));
        if (self.peers_len >= peers_in_group_max) {
            return error.TooManyPeersInGroup;
        }
        self.peers[self.peers_len] = peer.*;
        self.peers_len += 1;
        assert(self.peers_len <= peers_in_group_max);
    }

    pub fn push_name_record(self: *ConfirmGroup, record: *const MonadNameRecord) Error!void {
        assert(record.signature.recid <= 3);
        if (self.name_records_len >= peers_in_group_max) {
            return error.TooManyPeersInGroup;
        }
        self.name_records[self.name_records_len] = record.*;
        self.name_records_len += 1;
        assert(self.name_records_len <= peers_in_group_max);
    }

    pub fn peers_slice(self: *const ConfirmGroup) []const NodeId {
        assert(self.peers_len <= peers_in_group_max);
        const out = self.peers[0..self.peers_len];
        assert(out.len == self.peers_len);
        return out;
    }

    pub fn name_records_slice(self: *const ConfirmGroup) []const MonadNameRecord {
        assert(self.name_records_len <= peers_in_group_max);
        const out = self.name_records[0..self.name_records_len];
        assert(out.len == self.name_records_len);
        return out;
    }

    pub fn eql(self: *const ConfirmGroup, other: *const ConfirmGroup) bool {
        assert(self.peers_len <= peers_in_group_max);
        assert(other.peers_len <= peers_in_group_max);
        if (!self.prepare.eql(&other.prepare)) return false;
        if (self.peers_len != other.peers_len) return false;
        if (self.name_records_len != other.name_records_len) return false;

        var peer_index: u16 = 0;
        while (peer_index < self.peers_len) : (peer_index += 1) {
            if (!self.peers[peer_index].eql(&other.peers[peer_index])) return false;
        }
        var rec_index: u16 = 0;
        while (rec_index < self.name_records_len) : (rec_index += 1) {
            if (!self.name_records[rec_index].eql(&other.name_records[rec_index])) return false;
        }
        return true;
    }

    pub fn peers_payload_len(self: *const ConfirmGroup) u32 {
        assert(self.peers_len <= peers_in_group_max);
        const node_id_rlp_len: u32 = 1 + crypto.compressed_public_key_bytes;
        const total = @as(u32, self.peers_len) * node_id_rlp_len;
        assert(total <= @as(u32, peers_in_group_max) * node_id_rlp_len);
        return total;
    }

    pub fn name_records_payload_len(self: *const ConfirmGroup) u32 {
        assert(self.name_records_len <= peers_in_group_max);
        var total: u32 = 0;
        var index: u16 = 0;
        while (index < self.name_records_len) : (index += 1) {
            total += self.name_records[index].encoded_len();
        }
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn payload_len(self: *const ConfirmGroup) u32 {
        const peers_len_enc = rlp.list_encoded_len(self.peers_payload_len());
        const records_len_enc = rlp.list_encoded_len(self.name_records_payload_len());
        const total = self.prepare.encoded_len() + peers_len_enc + records_len_enc;
        assert(total >= 40);
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const ConfirmGroup) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const ConfirmGroup, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.peers_len <= peers_in_group_max);
        assert(self.name_records_len <= peers_in_group_max);
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try self.prepare.encode(enc);

        try enc.encode_list_header(self.peers_payload_len());
        var peer_index: u16 = 0;
        while (peer_index < self.peers_len) : (peer_index += 1) {
            try encode_node_id(&self.peers[peer_index], enc);
        }

        try enc.encode_list_header(self.name_records_payload_len());
        var rec_index: u16 = 0;
        while (rec_index < self.name_records_len) : (rec_index += 1) {
            try self.name_records[rec_index].encode(enc);
        }
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode_into(dec: *rlp.Decoder, out: *ConfirmGroup) Error!void {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const prepare = try PrepareGroup.decode(&list);
        ConfirmGroup.init_empty(out, &prepare);

        var peers_list = try list.decode_list();
        while (!peers_list.is_eof()) {
            const peer = try decode_node_id(&peers_list);
            try out.push_peer(&peer);
        }

        var records_list = try list.decode_list();
        while (!records_list.is_eof()) {
            const record = try MonadNameRecord.decode(&records_list);
            try out.push_name_record(&record);
        }

        try list.expect_eof();
        assert(out.peers_len <= peers_in_group_max);
    }
};

pub const NoConfirm = struct {
    prepare: PrepareGroup,
    reason: NoConfirmReason,

    pub fn eql(self: *const NoConfirm, other: *const NoConfirm) bool {
        assert(is_valid_node_id(&self.prepare.validator_id));
        assert(is_valid_node_id(&other.prepare.validator_id));
        return self.prepare.eql(&other.prepare) and self.reason == other.reason;
    }

    pub fn payload_len(self: *const NoConfirm) u32 {
        assert(is_valid_node_id(&self.prepare.validator_id));
        const total = self.prepare.encoded_len() + self.reason.encoded_len();
        assert(total >= 40);
        assert(total <= 65);
        return total;
    }

    pub fn encoded_len(self: *const NoConfirm) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= 67);
        return total;
    }

    pub fn encode(self: *const NoConfirm, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(is_valid_node_id(&self.prepare.validator_id));
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try self.prepare.encode(enc);
        try self.reason.encode(enc);
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!NoConfirm {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const prepare = try PrepareGroup.decode(&list);
        const reason = try NoConfirmReason.decode(&list);
        try list.expect_eof();

        const result = NoConfirm{
            .prepare = prepare,
            .reason = reason,
        };
        assert(is_valid_node_id(&result.prepare.validator_id));
        return result;
    }
};

pub const PeerParticipation = struct {
    peer: NodeId,
    participation_score: u64,

    pub fn init(peer: *const NodeId, participation_score: u64) Error!PeerParticipation {
        assert(is_valid_node_id(peer));
        if (participation_score > participation_score_max) {
            return error.ParticipationScoreOutOfRange;
        }
        const entry = PeerParticipation{
            .peer = peer.*,
            .participation_score = participation_score,
        };
        assert(entry.participation_score <= participation_score_max);
        return entry;
    }

    pub fn eql(self: *const PeerParticipation, other: *const PeerParticipation) bool {
        assert(is_valid_node_id(&self.peer));
        assert(self.participation_score <= participation_score_max);
        return self.peer.eql(&other.peer) and
            self.participation_score == other.participation_score;
    }

    pub fn payload_len(self: *const PeerParticipation) u32 {
        assert(is_valid_node_id(&self.peer));
        assert(self.participation_score <= participation_score_max);
        const compressed = self.peer.to_compressed();
        const total = rlp.bytes_encoded_len(&compressed) +
            rlp.u64_encoded_len(self.participation_score);
        assert(total == 35);
        return total;
    }

    pub fn encoded_len(self: *const PeerParticipation) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total == 36);
        return total;
    }

    pub fn encode(self: *const PeerParticipation, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(is_valid_node_id(&self.peer));
        assert(self.participation_score <= participation_score_max);
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try encode_node_id(&self.peer, enc);
        try enc.encode_u64(self.participation_score);
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode(dec: *rlp.Decoder) Error!PeerParticipation {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const peer = try decode_node_id(&list);
        const score = try list.decode_u64();
        try list.expect_eof();

        const entry = try PeerParticipation.init(&peer, score);
        assert(entry.participation_score <= participation_score_max);
        return entry;
    }
};

pub const PeerParticipationReport = struct {
    reporter: NodeId,
    validator_id: NodeId,
    round_span: RoundSpan,
    peer_scores: [peers_in_group_max]PeerParticipation,
    peer_scores_len: u16,

    pub fn init_empty(
        out: *PeerParticipationReport,
        reporter: *const NodeId,
        validator_id: *const NodeId,
        round_span: RoundSpan,
    ) void {
        assert(is_valid_node_id(reporter));
        assert(is_valid_node_id(validator_id));
        assert(round_span.start < round_span.end);
        out.reporter = reporter.*;
        out.validator_id = validator_id.*;
        out.round_span = round_span;
        out.peer_scores_len = 0;
        assert(out.peer_scores_len == 0);
    }

    pub fn push_score(self: *PeerParticipationReport, entry: *const PeerParticipation) Error!void {
        assert(entry.participation_score <= participation_score_max);
        if (self.peer_scores_len >= peers_in_group_max) {
            return error.TooManyPeersInGroup;
        }
        self.peer_scores[self.peer_scores_len] = entry.*;
        self.peer_scores_len += 1;
        assert(self.peer_scores_len <= peers_in_group_max);
    }

    pub fn scores_slice(self: *const PeerParticipationReport) []const PeerParticipation {
        assert(self.peer_scores_len <= peers_in_group_max);
        const out = self.peer_scores[0..self.peer_scores_len];
        assert(out.len == self.peer_scores_len);
        return out;
    }

    pub fn eql(self: *const PeerParticipationReport, other: *const PeerParticipationReport) bool {
        assert(self.peer_scores_len <= peers_in_group_max);
        assert(other.peer_scores_len <= peers_in_group_max);
        if (!self.reporter.eql(&other.reporter)) return false;
        if (!self.validator_id.eql(&other.validator_id)) return false;
        if (!self.round_span.eql(other.round_span)) return false;
        if (self.peer_scores_len != other.peer_scores_len) return false;

        var index: u16 = 0;
        while (index < self.peer_scores_len) : (index += 1) {
            if (!self.peer_scores[index].eql(&other.peer_scores[index])) return false;
        }
        return true;
    }

    pub fn scores_payload_len(self: *const PeerParticipationReport) u32 {
        assert(self.peer_scores_len <= peers_in_group_max);
        var total: u32 = 0;
        var index: u16 = 0;
        while (index < self.peer_scores_len) : (index += 1) {
            total += self.peer_scores[index].encoded_len();
        }
        assert(total == @as(u32, self.peer_scores_len) * 36);
        return total;
    }

    pub fn payload_len(self: *const PeerParticipationReport) u32 {
        assert(is_valid_node_id(&self.reporter));
        assert(is_valid_node_id(&self.validator_id));
        const rep_bytes = self.reporter.to_compressed();
        const val_bytes = self.validator_id.to_compressed();
        const scores_enc = rlp.list_encoded_len(self.scores_payload_len());
        const total = rlp.bytes_encoded_len(&rep_bytes) +
            rlp.bytes_encoded_len(&val_bytes) +
            self.round_span.encoded_len() +
            scores_enc;
        assert(total >= 72);
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const PeerParticipationReport) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const PeerParticipationReport, enc: *rlp.Encoder) rlp.RlpError!void {
        assert(self.peer_scores_len <= peers_in_group_max);
        const start_offset = enc.offset;
        try enc.encode_list_header(self.payload_len());
        try encode_node_id(&self.reporter, enc);
        try encode_node_id(&self.validator_id, enc);
        try self.round_span.encode(enc);

        try enc.encode_list_header(self.scores_payload_len());
        var index: u16 = 0;
        while (index < self.peer_scores_len) : (index += 1) {
            try self.peer_scores[index].encode(enc);
        }
        assert(enc.offset - start_offset == self.encoded_len());
    }

    pub fn decode_into(dec: *rlp.Decoder, out: *PeerParticipationReport) Error!void {
        assert(dec.offset <= dec.data.len);
        var list = try dec.decode_list();
        const reporter = try decode_node_id(&list);
        const validator_id = try decode_node_id(&list);
        const round_span = try RoundSpan.decode(&list);
        PeerParticipationReport.init_empty(out, &reporter, &validator_id, round_span);

        var scores_list = try list.decode_list();
        while (!scores_list.is_eof()) {
            const score_entry = try PeerParticipation.decode(&scores_list);
            try out.push_score(&score_entry);
        }
        try list.expect_eof();
        assert(out.peer_scores_len <= peers_in_group_max);
    }
};

pub const FullNodesGroupMessage = union(MessageTag) {
    prepare_group: PrepareGroup,
    prepare_group_response: PrepareGroupResponse,
    confirm_group: ConfirmGroup,
    no_confirm: NoConfirm,
    participation_report: PeerParticipationReport,

    pub fn payload_len(self: *const FullNodesGroupMessage) u32 {
        const tag_byte: u8 = @intFromEnum(self.*);
        assert(tag_byte >= 1);
        assert(tag_byte <= 5);
        const base = rlp.u64_encoded_len(group_message_version) + rlp.u64_encoded_len(tag_byte);
        const extra: u32 = switch (self.*) {
            .prepare_group => |*m| m.encoded_len(),
            .prepare_group_response => |*m| m.encoded_len(),
            .confirm_group => |*m| m.encoded_len(),
            .no_confirm => |*m| m.encoded_len(),
            .participation_report => |*m| m.encoded_len(),
        };
        const total = base + extra;
        assert(total > base);
        assert(total < group_message_rlp_bytes_max);
        return total;
    }

    pub fn encoded_len(self: *const FullNodesGroupMessage) u32 {
        const inner = self.payload_len();
        const total = rlp.list_encoded_len(inner);
        assert(total > inner);
        assert(total <= group_message_rlp_bytes_max);
        return total;
    }

    pub fn encode(self: *const FullNodesGroupMessage, buffer: []u8) rlp.RlpError![]const u8 {
        var enc = rlp.Encoder.init(buffer);
        const inner = self.payload_len();
        const tag_byte: u8 = @intFromEnum(self.*);
        assert(tag_byte >= 1);
        assert(tag_byte <= 5);

        try enc.encode_list_header(inner);
        try enc.encode_u64(group_message_version);
        try enc.encode_u64(tag_byte);
        switch (self.*) {
            .prepare_group => |*m| try m.encode(&enc),
            .prepare_group_response => |*m| try m.encode(&enc),
            .confirm_group => |*m| try m.encode(&enc),
            .no_confirm => |*m| try m.encode(&enc),
            .participation_report => |*m| try m.encode(&enc),
        }

        const out = enc.written();
        assert(out.len == self.encoded_len());
        return out;
    }

    pub fn decode_into(data: []const u8, out: *FullNodesGroupMessage) Error!void {
        assert(data.len <= std.math.maxInt(u32));
        var dec = rlp.Decoder.init(data);
        var list = try dec.decode_list();
        try dec.expect_eof();

        const version = try list.decode_u16();
        if (version != group_message_version) {
            return error.UnsupportedVersion;
        }

        const tag_raw = try list.decode_u8();
        const tag = MessageTag.from_u8(tag_raw) orelse return error.UnknownMessageTag;
        switch (tag) {
            .prepare_group => out.* = .{ .prepare_group = try PrepareGroup.decode(&list) },
            .prepare_group_response => {
                out.* = .{ .prepare_group_response = try PrepareGroupResponse.decode(&list) };
            },
            .confirm_group => {
                out.* = .{ .confirm_group = undefined };
                try ConfirmGroup.decode_into(&list, &out.confirm_group);
            },
            .no_confirm => out.* = .{ .no_confirm = try NoConfirm.decode(&list) },
            .participation_report => {
                out.* = .{ .participation_report = undefined };
                try PeerParticipationReport.decode_into(&list, &out.participation_report);
            },
        }
        try list.expect_eof();
        assert(@intFromEnum(out.*) == tag_raw);
    }
};

fn is_valid_node_id(node_id: *const NodeId) bool {
    const valid = node_id.compressed.len == crypto.compressed_public_key_bytes and
        (node_id.compressed[0] == 0x02 or node_id.compressed[0] == 0x03);
    assert(node_id.compressed.len == 33);
    assert(valid == (node_id.compressed[0] == 0x02 or node_id.compressed[0] == 0x03));
    return valid;
}

fn encode_node_id(node_id: *const NodeId, enc: *rlp.Encoder) rlp.RlpError!void {
    assert(is_valid_node_id(node_id));
    const compressed = node_id.to_compressed();
    const start_offset = enc.offset;
    try enc.encode_bytes(&compressed);
    assert(enc.offset - start_offset == rlp.bytes_encoded_len(&compressed));
}

fn decode_node_id(dec: *rlp.Decoder) Error!NodeId {
    assert(dec.offset <= dec.data.len);
    const bytes = try dec.decode_bytes();
    if (bytes.len != crypto.compressed_public_key_bytes) {
        return error.InvalidNodeId;
    }
    const pubkey = crypto.PublicKey.from_slice(bytes) catch return error.InvalidNodeId;
    assert(is_valid_node_id(&pubkey));
    return pubkey;
}

comptime {
    comptime_assert(group_message_version == 1);
    comptime_assert(peers_in_group_max == 500);
    comptime_assert(participation_score_max == 100);
    comptime_assert(@sizeOf(RoundSpan) == 16);
    comptime_assert(group_message_rlp_bytes_max >= 145 * 1024);
}

fn expect_snapshot_roundtrip(hex_str: []const u8, out: *FullNodesGroupMessage) !void {
    assert(hex_str.len % 2 == 0);
    var raw: [4096]u8 = undefined;
    const decoded_bytes = try std.fmt.hexToBytes(&raw, hex_str);
    try FullNodesGroupMessage.decode_into(decoded_bytes, out);

    var reenc_buf: [4096]u8 = undefined;
    const reencoded = try out.encode(&reenc_buf);
    try std.testing.expectEqualSlices(u8, decoded_bytes, reencoded);
    assert(reencoded.len == decoded_bytes.len);
}

test "monad insta snapshots for NoConfirm and ParticipationReport match bit-for-bit" {
    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const msg = try static_alloc.allocator().create(FullNodesGroupMessage);
    static_alloc.seal();

    // Snapshot: monad_raptorcast__raptorcast_secondary__group_message__tests__no_conf_encoded.snap
    try expect_snapshot_roundtrip(
        "eb0104e8e5a102f0138192596eea59a45c319836046818239f702907ebc9478892ff3e950995a40e181ec101",
        msg,
    );
    try std.testing.expectEqual(MessageTag.no_confirm, std.meta.activeTag(msg.*));
    try std.testing.expectEqual(@as(u64, 14), msg.no_confirm.prepare.max_group_size);
    try std.testing.expectEqual(@as(u64, 24), msg.no_confirm.prepare.start_round);
    try std.testing.expectEqual(@as(u64, 30), msg.no_confirm.prepare.end_round);
    try std.testing.expectEqual(NoConfirmReason.group_full, msg.no_confirm.reason);

    // Snapshot: ...__participation_report_encoded.snap
    try expect_snapshot_roundtrip(
        "f8b90105f8b5a10316e2ccd9f8cca259fb8169655abffabed7c9dba71fb9ca898bfbd55be9ace684" ++
            "a10334944627833fe16cc7e21cd5e1442b42b3eb9bbd0cdd266e449a9dc026b45a39c20a14f86c" ++
            "e3a103efb87e9679dd855714c66e0e262b8a73b359cf4ff92124b3f7f556fd3cf1544155e3a102" ++
            "871061053f395ab80a6ba139fe2ed41d3d99c3df3f9d8b311ecac952f85af80564e3a10240ea8c" ++
            "b9e6e89c92f987e3a87a54ec5975a5fe0dfa8b1c3953311df1346f230c80",
        msg,
    );
    try std.testing.expectEqual(MessageTag.participation_report, std.meta.activeTag(msg.*));
    try std.testing.expectEqual(@as(u64, 10), msg.participation_report.round_span.start);
    try std.testing.expectEqual(@as(u64, 20), msg.participation_report.round_span.end);
    try std.testing.expectEqual(@as(u16, 3), msg.participation_report.peer_scores_len);
    try std.testing.expectEqual(
        @as(u64, 85),
        msg.participation_report.peer_scores[0].participation_score,
    );
    try std.testing.expectEqual(
        @as(u64, 100),
        msg.participation_report.peer_scores[1].participation_score,
    );
    try std.testing.expectEqual(
        @as(u64, 0),
        msg.participation_report.peer_scores[2].participation_score,
    );
}

test "all 5 FullNodesGroupMessage variants roundtrip and reject malformed inputs" {
    var prng = stdx.Prng.from_seed(0xA11CE);
    const val_kp = crypto.KeyPair.generate(&prng);
    const peer1_kp = crypto.KeyPair.generate(&prng);
    const peer2_kp = crypto.KeyPair.generate(&prng);

    var backing: [256 * 1024]u8 align(16) = undefined;
    var static_alloc: stdx.StaticAllocator = undefined;
    static_alloc.init(&backing);
    const gpa = static_alloc.allocator();
    const out_msg = try gpa.create(FullNodesGroupMessage);
    const decoded_msg = try gpa.create(FullNodesGroupMessage);
    const wire_buf = try gpa.alloc(u8, 4096);
    static_alloc.seal();

    const prep = PrepareGroup{
        .validator_id = val_kp.public_key,
        .max_group_size = 4,
        .start_round = 14,
        .end_round = 20,
    };

    // 1. PrepareGroup
    out_msg.* = .{ .prepare_group = prep };
    const prep_wire = try out_msg.encode(wire_buf);
    var prep_saved: [64]u8 = undefined;
    const prep_len = prep_wire.len;
    @memcpy(prep_saved[0..prep_len], prep_wire);
    try FullNodesGroupMessage.decode_into(prep_saved[0..prep_len], decoded_msg);
    try std.testing.expect(prep.eql(&decoded_msg.prepare_group));

    // 2. PrepareGroupResponse
    const resp = PrepareGroupResponse{
        .req = prep,
        .node_id = peer1_kp.public_key,
        .accept = true,
    };
    out_msg.* = .{ .prepare_group_response = resp };
    const resp_wire = try out_msg.encode(wire_buf);
    try FullNodesGroupMessage.decode_into(resp_wire, decoded_msg);
    try std.testing.expect(resp.eql(&decoded_msg.prepare_group_response));

    // 3. ConfirmGroup with matching peers and signed MonadNameRecords
    const nr1 = try NameRecord.init(.{
        .ip = .{ 10, 0, 0, 1 },
        .tcp_port = 8000,
        .udp_port = 8000,
        .authenticated_udp_port = 8001,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 1,
        .revision = 0,
    });
    const nr2 = try NameRecord.init(.{
        .ip = .{ 10, 0, 0, 2 },
        .tcp_port = 8010,
        .udp_port = 8010,
        .authenticated_udp_port = 8011,
        .direct_udp_port = null,
        .encrypted_tcp_port = null,
        .capabilities = 0,
        .seq = 2,
        .revision = 0,
    });
    const signed1 = try MonadNameRecord.sign(&nr1, &peer1_kp);
    const signed2 = try MonadNameRecord.sign(&nr2, &peer2_kp);

    out_msg.* = .{ .confirm_group = undefined };
    ConfirmGroup.init_empty(&out_msg.confirm_group, &prep);
    try out_msg.confirm_group.push_peer(&peer1_kp.public_key);
    try out_msg.confirm_group.push_peer(&peer2_kp.public_key);
    try out_msg.confirm_group.push_name_record(&signed1);
    try out_msg.confirm_group.push_name_record(&signed2);
    const conf_wire = try out_msg.encode(wire_buf);
    try FullNodesGroupMessage.decode_into(conf_wire, decoded_msg);
    try std.testing.expect(out_msg.confirm_group.eql(&decoded_msg.confirm_group));

    // 4. Negative space: version 0/2, bad tag, trailing bytes, extra NoConfirmReason byte,
    // score > 100, invalid RoundSpan, and > 500 peers in ConfirmGroup.
    try std.testing.expectError(
        error.UnsupportedVersion,
        FullNodesGroupMessage.decode_into(&.{ 0xc2, 0x80, 0x01 }, decoded_msg),
    );
    try std.testing.expectError(
        error.UnsupportedVersion,
        FullNodesGroupMessage.decode_into(&.{ 0xc2, 0x02, 0x01 }, decoded_msg),
    );
    try std.testing.expectError(
        error.UnknownMessageTag,
        FullNodesGroupMessage.decode_into(&.{ 0xc2, 0x01, 0x06 }, decoded_msg),
    );
    var trailing_buf: [65]u8 = undefined;
    @memcpy(trailing_buf[0..prep_len], prep_saved[0..prep_len]);
    trailing_buf[prep_len] = 0x00;
    try std.testing.expectError(
        error.TrailingBytes,
        FullNodesGroupMessage.decode_into(trailing_buf[0 .. prep_len + 1], decoded_msg),
    );

    var bad_reason_dec = rlp.Decoder.init(&.{ 0xc2, 0x01, 0xff });
    try std.testing.expectError(error.TrailingBytes, NoConfirmReason.decode(&bad_reason_dec));

    try std.testing.expectError(
        error.ParticipationScoreOutOfRange,
        PeerParticipation.init(&peer1_kp.public_key, 101),
    );
    try std.testing.expectError(error.InvalidRoundSpan, RoundSpan.init(20, 20));
    try std.testing.expectError(error.InvalidRoundSpan, RoundSpan.init(25, 20));

    // ConfirmGroup with 501 peers (> peers_in_group_max) is rejected on decode.
    var oversize_backing: [32 * 1024]u8 align(16) = undefined;
    var oversize_alloc: stdx.StaticAllocator = undefined;
    oversize_alloc.init(&oversize_backing);
    const over_buf = try oversize_alloc.allocator().alloc(u8, 24 * 1024);
    oversize_alloc.seal();
    const compressed_p1 = peer1_kp.public_key.to_compressed();
    const peers_payload: u32 = @as(u32, peers_in_group_max + 1) *
        rlp.bytes_encoded_len(&compressed_p1);
    const empty_records_enc: u32 = rlp.list_encoded_len(0);
    const confirm_payload: u32 = prep.encoded_len() +
        rlp.list_encoded_len(peers_payload) +
        empty_records_enc;
    const outer_payload: u32 = rlp.u64_encoded_len(group_message_version) +
        rlp.u64_encoded_len(@intFromEnum(MessageTag.confirm_group)) +
        rlp.list_encoded_len(confirm_payload);
    var enc = rlp.Encoder.init(over_buf);
    try enc.encode_list_header(outer_payload);
    try enc.encode_u64(group_message_version);
    try enc.encode_u64(@intFromEnum(MessageTag.confirm_group));
    try enc.encode_list_header(confirm_payload);
    try prep.encode(&enc);
    try enc.encode_list_header(peers_payload);
    var count: u16 = 0;
    while (count < peers_in_group_max + 1) : (count += 1) {
        try enc.encode_bytes(&compressed_p1);
    }
    try enc.encode_list_header(0);
    try std.testing.expectError(
        error.TooManyPeersInGroup,
        FullNodesGroupMessage.decode_into(enc.written(), decoded_msg),
    );
}
