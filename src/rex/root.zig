//! Client library for Rex's control and data protocols. Nothing outside this
//! directory should know Rex's wire format.

pub const ws = @import("ws.zig");
pub const pipe_win = @import("pipe_win.zig");
pub const wire = @import("wire.zig");
pub const event = @import("event.zig");
pub const control = @import("control.zig");
pub const rex1 = @import("rex1.zig");
pub const data = @import("data.zig");
pub const mirror = @import("mirror.zig");
pub const input = @import("input.zig");
pub const api = @import("api.zig");
pub const view = @import("view.zig");
pub const transfer = @import("transfer.zig");
pub const sync = @import("sync.zig");
/// For measurements only (Phase B): an allocator that counts.
pub const counting = @import("counting.zig");

test {
    _ = ws;
    _ = pipe_win;
    _ = wire;
    _ = event;
    _ = @import("rex_fake");
    _ = control;
    _ = rex1;
    _ = data;
    _ = mirror;
    _ = input;
    _ = api;
    _ = view;
    _ = transfer;
    _ = sync;
    _ = @import("escape.zig");
    _ = @import("measure.zig");
    _ = counting;
}
