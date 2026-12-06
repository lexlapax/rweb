//! Standalone browser smoke test for the native Windows bridge. The only upstream
//! is the synthetic Rex made here. This build does not discover or connect to a live Rex.

const std = @import("std");
const builtin = @import("builtin");
const rex = @import("rex");
const hub = @import("hub.zig");
const layout = @import("layout.zig");
const server = @import("server.zig");
const Io = std.Io;

comptime {
    if (builtin.mode != .debug and builtin.mode != .safe)
        @compileError("the smoke executable uses std's SafeAllocator");
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const console = Io.File.stderr();
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2 and std.mem.eql(u8, args[1], "--help")) {
        try Io.File.stdout().writeStreamingAll(io, "Run rweb-windows-smoke from an interactive console and open the displayed loopback URL. Ctrl+C stops it.\n");
        return;
    }
    if (args.len != 1) return error.UnexpectedArguments;
    if (!try console.isTty(io)) return error.InteractiveConsoleRequired;

    var token: [layout.secret_len]u8 = undefined;
    try layout.newSecret(io, &token);
    defer std.crypto.secureZero(u8, &token);

    const gpa = init.gpa;
    const fake = try @import("rex_fake").Fake.startLoopback(gpa, io);
    defer fake.deinit();
    const session = try fake.createSession("rweb-test-windows-smoke");
    try fake.feed(session.block_id, "\x1b[32mNative rweb smoke test\x1b[0m \xe2\x80\x94 synthetic Rex\r\nType here to see your input echoed.\r\n> ");
    const ctl = try rex.control.Control.open(gpa, io, .{ .connector = fake.loopbackConnector() });
    defer ctl.close();
    const h = try hub.Hub.open(gpa, io, ctl, .{ .token_mode = true, .version = @import("build_options").version });
    defer h.close();
    const srv = blk: {
        var bound = try server.bindIpv4Loopback(io, 0);
        errdefer bound.deinit(io);
        break :blk try server.Server.startBound(gpa, io, h, .{
            .listen = bound.listen,
            .access = .{ .token = &token, .allowed_hosts = &.{"127.0.0.1"} },
        }, bound);
    };
    defer srv.stop();

    var buf: [160]u8 = undefined;
    const url = try std.fmt.bufPrint(&buf, "Open http://127.0.0.1:{d}/?token={s}\r\n", .{ srv.port, &token });
    try console.writeStreamingAll(io, url);
    while (true) io.sleep(.fromSeconds(3600), .awake) catch return;
}

test {
    _ = server;
}
