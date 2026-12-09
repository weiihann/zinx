pub const tai64 = @import("wireauth/tai64.zig");
pub const messages = @import("wireauth/messages.zig");
pub const protocol = @import("wireauth/protocol.zig");
pub const replay_filter = @import("wireauth/replay_filter.zig");
pub const tables = @import("wireauth/tables.zig");
pub const manager = @import("wireauth/manager.zig");

pub const Tai64N = tai64.Tai64N;
pub const IpAddr = messages.IpAddr;
pub const SocketAddr = messages.SocketAddr;
pub const HandshakeInitiation = messages.HandshakeInitiation;
pub const HandshakeResponse = messages.HandshakeResponse;
pub const CookieReply = messages.CookieReply;
pub const DataPacketHeader = messages.DataPacketHeader;
pub const ParsedPacket = messages.ParsedPacket;
pub const parse_packet = messages.parse_packet;

pub const HandshakeState = protocol.HandshakeState;
pub const TransportKeys = protocol.TransportKeys;
pub const ReplayFilter = replay_filter.ReplayFilter;
pub const OutboundPacket = tables.OutboundPacket;
pub const OutboundQueue = tables.OutboundQueue;
pub const PeerTimestampTable = tables.PeerTimestampTable;
pub const PeerCookieTable = tables.PeerCookieTable;
pub const IpHistoryTable = tables.IpHistoryTable;

pub const Config = manager.Config;
pub const Manager = manager.Manager;
pub const DispatchResult = manager.DispatchResult;
pub const ManagerError = manager.Error;

test {
    _ = @import("wireauth/tai64.zig");
    _ = @import("wireauth/messages.zig");
    _ = @import("wireauth/protocol.zig");
    _ = @import("wireauth/replay_filter.zig");
    _ = @import("wireauth/tables.zig");
    _ = @import("wireauth/manager.zig");
}
