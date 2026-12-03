//! WebSocket client (RFC 6455) over a unix socket, enough to talk to Rex:
//! no TLS, no extensions, no compression.
//!
//! The frame header parser is pure (`parseHeader`) so it can be tested and fuzzed
//! without a socket.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const pipe_win = @import("pipe_win.zig");

/// Underlying byte stream for a WebSocket connection: a socket (`Io.net.Stream`) everywhere, or a
/// Windows Named Pipe (`pipe_win.Pipe`) when talking to Rex on Windows.
pub const Stream = union(enum) {
    net: Io.net.Stream,
    pipe: if (builtin.os.tag == .windows) pipe_win.Pipe else void,

    pub fn fromNet(s: Io.net.Stream) Stream {
        return .{ .net = s };
    }

    pub fn fromPipe(p: pipe_win.Pipe) Stream {
        return .{ .pipe = p };
    }

    pub fn eql(a: Stream, b: Stream) bool {
        return switch (a) {
            .net => |na| switch (b) {
                .net => |nb| na.socket.handle == nb.socket.handle,
                .pipe => false,
            },
            .pipe => |pa| switch (b) {
                .pipe => |pb| if (comptime builtin.os.tag == .windows) pa.state == pb.state else true,
                .net => false,
            },
        };
    }

    pub fn shutdown(s: Stream, io: Io, how: Io.net.ShutdownHow) Io.net.ShutdownError!void {
        switch (s) {
            .net => |n| {
                if (comptime builtin.os.tag == .windows) {
                    if (how == .both) {
                        pipe_win.abortAfdSocket(n.socket.handle);
                        return;
                    }
                }
                return n.shutdown(io, how);
            },
            .pipe => |p| {
                if (comptime builtin.os.tag == .windows) p.shutdown();
            },
        }
    }

    pub fn close(s: Stream, io: Io) void {
        switch (s) {
            .net => |n| n.close(io),
            .pipe => |p| {
                if (comptime builtin.os.tag == .windows) p.close();
            },
        }
    }

    pub const Reader = union(enum) {
        net: Io.net.Stream.Reader,
        pipe: if (builtin.os.tag == .windows) pipe_win.Pipe.Reader else void,

        pub fn interface(r: *Reader) *Io.Reader {
            return switch (r.*) {
                .net => |*n| &n.interface,
                .pipe => |*p| if (comptime builtin.os.tag == .windows) &p.interface else unreachable,
            };
        }

        pub fn streamErr(r: *const Reader) ?SocketError {
            return switch (r.*) {
                .net => |n| if (n.err) |e| e else null,
                .pipe => |p| if (comptime builtin.os.tag == .windows) (if (p.err) |e| e else null) else null,
            };
        }
    };

    pub const Writer = union(enum) {
        net: Io.net.Stream.Writer,
        pipe: if (builtin.os.tag == .windows) pipe_win.Pipe.Writer else void,

        pub fn interface(w: *Writer) *Io.Writer {
            return switch (w.*) {
                .net => |*n| &n.interface,
                .pipe => |*p| if (comptime builtin.os.tag == .windows) &p.interface else unreachable,
            };
        }

        pub fn streamErr(w: *const Writer) ?SocketError {
            return switch (w.*) {
                .net => |n| if (n.err) |e| e else null,
                .pipe => |p| if (comptime builtin.os.tag == .windows) (if (p.err) |e| e else null) else null,
            };
        }
    };

    pub fn reader(s: Stream, io: Io, buffer: []u8) Reader {
        return switch (s) {
            .net => |n| .{ .net = n.reader(io, buffer) },
            .pipe => |p| if (comptime builtin.os.tag == .windows) .{ .pipe = p.reader(buffer) } else unreachable,
        };
    }

    pub fn writer(s: Stream, io: Io, buffer: []u8) Writer {
        return switch (s) {
            .net => |n| .{ .net = n.writer(io, buffer) },
            .pipe => |p| if (comptime builtin.os.tag == .windows) .{ .pipe = p.writer(buffer) } else unreachable,
        };
    }
};

pub const SocketError = Io.net.Stream.Reader.Error || Io.net.Stream.Writer.Error || pipe_win.IoError;

pub const Opcode = enum(u4) {
    continuation = 0,
    text = 1,
    binary = 2,
    close = 8,
    ping = 9,
    pong = 10,
    _,

    pub fn isControl(op: Opcode) bool {
        return @backingInt(op) >= 8;
    }
};

pub const Message = struct {
    opcode: Opcode,
    /// Owned by the allocator passed to `readMessage`.
    data: []u8,
};

pub const Header = struct {
    fin: bool,
    opcode: Opcode,
    masked: bool,
    len: u64,
    mask: [4]u8,
    /// Bytes the header occupied.
    size: usize,
};

pub const ParseError = error{
    /// Not enough bytes yet; read more and retry.
    NeedMore,
    /// Reserved bits set (no extension was negotiated) or a reserved opcode.
    Protocol,
    /// A control frame that is fragmented or longer than 125 bytes.
    BadControl,
    /// Payload length above `max_len`.
    TooLarge,
};

/// Parse one frame header from the start of `bytes`.
pub fn parseHeader(bytes: []const u8, max_len: u64) ParseError!Header {
    if (bytes.len < 2) return error.NeedMore;
    const b0 = bytes[0];
    const b1 = bytes[1];
    if (b0 & 0x70 != 0) return error.Protocol;
    const op: Opcode = @fromBackingInt(@intCast(@as(u4, @truncate(b0))));
    switch (op) {
        .continuation, .text, .binary, .close, .ping, .pong => {},
        _ => return error.Protocol,
    }
    const fin = b0 & 0x80 != 0;
    const masked = b1 & 0x80 != 0;
    var len: u64 = b1 & 0x7f;
    var n: usize = 2;
    if (len == 126) {
        if (bytes.len < 4) return error.NeedMore;
        len = std.mem.readInt(u16, bytes[2..4], .big);
        n = 4;
    } else if (len == 127) {
        if (bytes.len < 10) return error.NeedMore;
        len = std.mem.readInt(u64, bytes[2..10], .big);
        if (len >> 63 != 0) return error.Protocol;
        n = 10;
    }
    if (op.isControl()) {
        if (!fin or len > 125) return error.BadControl;
    } else if (len > max_len) {
        return error.TooLarge;
    }
    var mask: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (bytes.len < n + 4) return error.NeedMore;
        @memcpy(&mask, bytes[n .. n + 4]);
        n += 4;
    }
    return .{ .fin = fin, .opcode = op, .masked = masked, .len = len, .mask = mask, .size = n };
}

/// Write a frame header into `out`; returns its length. Client frames are masked.
pub fn writeHeader(out: *[14]u8, op: Opcode, len: usize, mask: [4]u8, masked: bool) usize {
    out[0] = 0x80 | @as(u8, @backingInt(op));
    const m: u8 = if (masked) 0x80 else 0;
    var n: usize = 2;
    if (len < 126) {
        out[1] = m | @as(u8, @intCast(len));
    } else if (len <= 0xffff) {
        out[1] = m | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(len), .big);
        n = 4;
    } else {
        out[1] = m | 127;
        std.mem.writeInt(u64, out[2..10], len, .big);
        n = 10;
    }
    if (!masked) return n;
    @memcpy(out[n .. n + 4], &mask);
    return n + 4;
}

pub fn acceptKey(key: []const u8) [28]u8 {
    var sha1 = std.crypto.hash.Sha1.init(.{});
    sha1.update(key);
    sha1.update("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    var digest: [20]u8 = undefined;
    sha1.final(&digest);
    var accept: [28]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&accept, &digest);
    return accept;
}

pub const Client = Conn;

/// How long a handshake (the HTTP upgrade and the protocol's first messages) may take.
pub const handshake_timeout_ms: u32 = 10_000;

/// How long a frame written to Rex may take when its call has no timeout of its own (pongs, a
/// data stream's frames): see `Conn.write_timeout_ms`.
pub const write_timeout_ms: u32 = 10_000;

/// Largest message read during a handshake (the control WELCOME, a data WELCOME or REJECT):
/// every connection has a limit from its first read, raised once the handshake is done.
pub const handshake_max_message: u64 = 64 * 1024;

/// A deadline for a handshake: shuts `stream` (so a blocked read returns) unless stopped first.
/// Stop it before the stream is closed, on every path, and call `finish` before publishing what
/// the handshake made: a watchdog that fired has shut the socket, so the handshake has failed
/// even when its last read got in first.
pub const Watchdog = struct {
    /// The result is whether it fired (shut the stream).
    future: Io.Future(bool),

    pub fn start(io: Io, stream: Stream, timeout_ms: u32) Io.ConcurrentError!Watchdog {
        return .{ .future = try io.concurrent(run, .{ io, stream, timeout_ms }) };
    }

    fn run(io: Io, stream: Stream, timeout_ms: u32) bool {
        io.sleep(.fromMilliseconds(timeout_ms), .awake) catch return false; // stopped in time
        stream.shutdown(io, .both) catch {};
        return true;
    }

    /// Stop it (again is fine) and say whether it fired first.
    pub fn stopFired(w: *Watchdog, io: Io) bool {
        return w.future.cancel(io);
    }

    pub fn stop(w: *Watchdog, io: Io) void {
        _ = w.stopFired(io);
    }

    /// Stop it; `error.HandshakeTimeout` if it had already fired.
    pub fn finish(w: *Watchdog, io: Io) error{HandshakeTimeout}!void {
        if (w.stopFired(io)) return error.HandshakeTimeout;
    }
};

pub const PeerError = error{
    /// The process on the other end of Rex's socket is not running as this user (or the OS
    /// would not say who it is): something else took the socket's path.
    WrongPeer,
};

/// Opens a stream to a Rex server. A caller supplying a connector must authenticate the peer
/// before returning the stream and keep its context alive through control and data reconnects.
pub const Connector = struct {
    context: *anyopaque,
    dial: *const fn (*anyopaque, Io) anyerror!Stream,
};

pub fn connect(gpa: Allocator, io: Io, socket_path: []const u8, connector: ?Connector) !Stream {
    if (connector) |c| return c.dial(c.context, io);
    if (comptime builtin.os.tag == .windows) return Stream.fromPipe(try pipe_win.connect(gpa, socket_path));
    return Stream.fromNet(try connectUnix(io, socket_path));
}
const ws_connect = connect;

/// Connect to the unix socket at `socket_path` and check that the server runs as this user.
pub fn connectUnix(io: Io, socket_path: []const u8) !Io.net.Stream {
    if (comptime builtin.os.tag == .windows) return error.UnsupportedRexTransport;
    const addr = try Io.net.UnixAddress.init(socket_path);
    const stream = try addr.connect(io);
    errdefer stream.close(io);
    try checkPeer(stream);
    return stream;
}

/// `error.WrongPeer` unless the other end of the unix socket `stream` runs as this user.
pub fn checkPeer(stream: Io.net.Stream) PeerError!void {
    const uid = peerUid(stream) orelse return error.WrongPeer;
    if (!peerAllowed(uid, myUid())) return error.WrongPeer;
}

/// This process's effective uid: what the kernel reports to a peer as us.
pub fn myUid() u32 {
    return switch (builtin.os.tag) {
        .linux => std.os.linux.geteuid(),
        .windows => 0,
        else => @intCast(std.c.geteuid()),
    };
}

/// Who may serve Rex's socket: only this user (not even root, which has no reason to).
pub fn peerAllowed(peer_uid: u32, my_uid: u32) bool {
    return peer_uid == my_uid;
}

/// The uid of the process on the other end of a unix socket, if the OS will say.
pub fn peerUid(stream: Io.net.Stream) ?u32 {
    const fd = stream.socket.handle;
    switch (builtin.os.tag) {
        .macos, .freebsd, .netbsd, .openbsd => {
            var uid: std.c.uid_t = undefined;
            var gid: std.c.gid_t = undefined;
            if (getpeereid(fd, &uid, &gid) != 0) return null;
            return @intCast(uid);
        },
        .linux => {
            var cred: LinuxUcred = undefined;
            // The system call itself, so this needs no libc (the fuzz build links none).
            const linux = std.os.linux;
            var len: linux.socklen_t = @sizeOf(LinuxUcred);
            const rc = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &len);
            if (linux.errno(rc) != .SUCCESS) return null;
            if (len != @sizeOf(LinuxUcred)) return null;
            return cred.uid;
        },
        else => return null,
    }
}

const getpeereid = if (builtin.os.tag == .macos or builtin.os.tag == .freebsd or builtin.os.tag == .netbsd or builtin.os.tag == .openbsd)
    struct {
        extern "c" fn getpeereid(fd: c_int, uid: *std.c.uid_t, gid: *std.c.gid_t) c_int;
    }.getpeereid
else
    struct {
        fn stub(_: anytype, _: anytype, _: anytype) c_int {
            return -1;
        }
    }.stub;

/// Linux's `struct ucred` (`SO_PEERCRED`), which std does not declare: the same on every Linux
/// architecture (pid_t, uid_t and gid_t are 32 bits on all of them).
const LinuxUcred = extern struct { pid: i32, uid: u32, gid: u32 };

comptime {
    std.debug.assert(@sizeOf(LinuxUcred) == 12 and @offsetOf(LinuxUcred, "uid") == 4);
    if (builtin.os.tag == .linux) std.debug.assert(@sizeOf(std.os.linux.uid_t) == 4 and @sizeOf(std.os.linux.pid_t) == 4);
}

/// Most pings and pongs a peer may send in any one second: each ping makes us write a pong, so a
/// flood is work we do for the peer. A connection that stays idle with a ping every few seconds is
/// far below it.
pub const max_control_per_second = 64;
/// Most frames in one fragmented message.
pub const max_frames_per_message: u32 = 4096;

/// A sliding one-second window over the times of the last `max_control_per_second` control frames.
pub const ControlRate = struct {
    times: [max_control_per_second]i64 = undefined,
    next: usize = 0,
    seen: usize = 0,
    /// For a limit above `max_control_per_second` (tests and the fuzzer only): frames counted in
    /// whole seconds from `bucket_start_ms`.
    bucket_start_ms: i64 = std.math.minInt(i64),
    bucket_count: u64 = 0,

    /// Count a control frame at `now_ms`; false if it is one too many for the last second.
    pub fn allow(r: *ControlRate, now_ms: i64) bool {
        return r.allowUpTo(now_ms, max_control_per_second);
    }

    /// As `allow`, with at most `limit` frames a second. Up to `max_control_per_second` the window
    /// slides; above it (only tests and the fuzzer raise it) it is counted in whole seconds.
    pub fn allowUpTo(r: *ControlRate, now_ms: i64, limit: u32) bool {
        if (limit > max_control_per_second) {
            if (now_ms -| r.bucket_start_ms >= 1000) {
                r.bucket_start_ms = now_ms;
                r.bucket_count = 0;
            }
            if (r.bucket_count >= limit) return false;
            r.bucket_count += 1;
            return true;
        }
        // The frame `limit` back from the newest, when there have been that many.
        if (r.seen >= limit) {
            const oldest = r.times[(r.next + max_control_per_second - limit) % max_control_per_second];
            if (limit == 0 or now_ms - oldest < 1000) return false;
        }
        r.times[r.next] = now_ms;
        r.next = (r.next + 1) % max_control_per_second;
        if (r.seen < max_control_per_second) r.seen += 1;
        return true;
    }
};

/// One end of a WebSocket. A client masks what it sends; a server does not.
pub const Conn = struct {
    io: Io,
    stream: Stream,
    reader: Stream.Reader,
    writer: Stream.Writer,
    /// Set for a connection an HTTP server upgraded (`fromHttp`): frames are read and written through
    /// the server's reader and writer. Null: through the fields above, this connection's own (`in`,
    /// `out`).
    http: ?Ends = null,
    /// False when the stream belongs to someone else (an HTTP server connection).
    owns_stream: bool = true,
    write_mutex: Io.Mutex = .init,
    /// The write in progress must end by this time (ms on the awake clock); 0: no write is timed;
    /// `deadline_fired`: the watcher shut the stream. One watcher task per connection watches it
    /// (`watch`), started by the first timed write, rather than a task per frame.
    deadline: std.atomic.Value(i64) = .init(0),
    watch_wake: Io.Event = .unset,
    watcher: ?Io.Future(void) = null,
    /// Watcher tasks started, for tests (at most one per connection).
    watch_starts: u32 = 0,
    /// True for the connecting side, which must mask its frames.
    is_client: bool = true,
    /// Server side: the subprotocol agreed in `accept` (one of the slices passed in).
    subprotocol: []const u8 = "",
    /// Largest message accepted, after reassembly.
    max_message: u64 = 64 * 1024 * 1024,
    /// Ping and pong frames in the last second: past `control_limit` the connection is a protocol
    /// error.
    control_rate: ControlRate = .{},
    /// Most ping and pong frames a second. Only tests and the fuzzer change it (the fuzzer raises
    /// it so an input can be a long run of control frames).
    control_limit: u32 = max_control_per_second,
    /// Longest a frame written with `writeFrame` may take; past it the stream is shut (see
    /// `writeFrameTimeout`). Null: no deadline (a browser connection, whose writes the bridge
    /// bounds itself). Connections to Rex set it once their handshake is done.
    write_timeout_ms: ?u32 = null,
    /// Ping and pong frames read so far, for a caller that counts them against its own limits
    /// (`readMessage` answers and drops them).
    control_frames: u64 = 0,
    /// The socket's buffers, only for a connection that owns its socket (`accept`, `connect`): one an
    /// HTTP server upgraded (`fromHttp`, every browser) reads and writes through the server's own.
    bufs: ?*[2][buf_len]u8 = null,

    pub const buf_len = 64 * 1024;

    pub const Ends = struct { r: *Io.Reader, w: *Io.Writer };

    /// Where frames are read from.
    fn in(c: *Conn) *Io.Reader {
        return if (c.http) |h| h.r else c.reader.interface();
    }

    /// Where frames are written to. Public for the fake Rex server, which writes raw bytes to test
    /// what a client does with a broken frame; everything else writes frames.
    pub fn out(c: *Conn) *Io.Writer {
        return if (c.http) |h| h.w else c.writer.interface();
    }

    /// Give a connection that owns its socket its own buffers (freed by `deinit`).
    fn ownBuffers(c: *Conn, gpa: Allocator) Allocator.Error!void {
        const b = try gpa.create([2][buf_len]u8);
        c.bufs = b;
        c.reader = c.stream.reader(c.io, &b[0]);
        c.writer = c.stream.writer(c.io, &b[1]);
    }

    /// Server side: read the upgrade request from an accepted `stream`, check it and answer 101.
    /// `subprotocol` is echoed if the client asked for it; otherwise the upgrade is refused.
    pub fn accept(gpa: Allocator, io: Io, stream: Stream, subprotocols: []const []const u8) !*Conn {
        const c = try gpa.create(Conn);
        errdefer gpa.destroy(c);
        c.* = .{ .io = io, .stream = stream, .reader = undefined, .writer = undefined, .is_client = false };
        try c.ownBuffers(gpa);
        errdefer gpa.destroy(c.bufs.?);
        const r = c.in();
        const w = c.out();

        const req_line = try r.takeDelimiterInclusive('\n');
        if (!std.mem.startsWith(u8, req_line, "GET ")) return error.BadRequest;
        var key: ?[]const u8 = null;
        var key_buf: [64]u8 = undefined;
        var chosen: ?[]const u8 = null;
        var lines: usize = 0;
        while (true) {
            const line = std.mem.trimEnd(u8, try r.takeDelimiterInclusive('\n'), "\r\n");
            if (line.len == 0) break;
            lines += 1;
            if (lines > 64) return error.BadRequest;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = line[0..colon];
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "sec-websocket-key") and value.len <= key_buf.len) {
                @memcpy(key_buf[0..value.len], value);
                key = key_buf[0..value.len];
            } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-protocol")) {
                var it = std.mem.tokenizeAny(u8, value, ", ");
                while (it.next()) |p| for (subprotocols) |sp| {
                    if (chosen == null and std.mem.eql(u8, p, sp)) chosen = sp;
                };
            }
        }
        const k = key orelse return error.BadRequest;
        const proto = chosen orelse {
            try w.writeAll("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            try w.flush();
            return error.BadSubprotocol;
        };
        const accept_val = acceptKey(k);
        try w.print(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
                "Sec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: {s}\r\n\r\n",
            .{ &accept_val, proto },
        );
        try w.flush();
        c.subprotocol = proto;
        return c;
    }

    /// Connect to `socket_path` (checking that its server runs as this user), then upgrade `path` to a WebSocket with `subprotocol`.
    pub fn connect(
        gpa: Allocator,
        io: Io,
        socket_path: []const u8,
        path: []const u8,
        subprotocol: []const u8,
    ) !*Conn {
        const stream = try ws_connect(gpa, io, socket_path, null);
        errdefer stream.close(io);
        return upgrade(gpa, io, stream, path, subprotocol, "");
    }

    /// Upgrade `path` to a WebSocket on an already connected `stream`. `extra_headers` is
    /// header lines, each ending in CRLF (for tests that send an Origin, say). Closes the
    /// stream on failure.
    pub fn connectStream(
        gpa: Allocator,
        io: Io,
        stream: Io.net.Stream,
        path: []const u8,
        subprotocol: ?[]const u8,
        extra_headers: []const u8,
    ) !*Conn {
        const s = Stream.fromNet(stream);
        errdefer s.close(io);
        return upgrade(gpa, io, s, path, subprotocol, extra_headers);
    }

    /// As `connectStream`, but a failure leaves `stream` open for the caller to close (one that
    /// published it so another task can shut it must unpublish it first). On success the
    /// connection owns the stream.
    pub fn upgrade(
        gpa: Allocator,
        io: Io,
        stream: Stream,
        path: []const u8,
        subprotocol: ?[]const u8,
        extra_headers: []const u8,
    ) !*Conn {
        const c = try gpa.create(Conn);
        errdefer gpa.destroy(c);
        c.* = .{ .io = io, .stream = stream, .reader = undefined, .writer = undefined };
        try c.ownBuffers(gpa);
        errdefer gpa.destroy(c.bufs.?);

        var key_raw: [16]u8 = undefined;
        io.random(&key_raw);
        var key: [24]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&key, &key_raw);

        const w = c.out();
        try w.print(
            "GET {s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n" ++
                "Connection: Upgrade\r\nSec-WebSocket-Key: {s}\r\nSec-WebSocket-Version: 13\r\n",
            .{ path, &key },
        );
        if (subprotocol) |sp| try w.print("Sec-WebSocket-Protocol: {s}\r\n", .{sp});
        try w.writeAll(extra_headers);
        try w.writeAll("\r\n");
        try w.flush();

        const expected = acceptKey(&key);
        const r = c.in();
        const status = try r.takeDelimiterInclusive('\n');
        if (!std.mem.startsWith(u8, status, "HTTP/1.1 101 ")) return error.UpgradeRefused;
        var accepted = false;
        var accept_count: usize = 0;
        var proto_ok = subprotocol == null;
        var proto_count: usize = 0;
        var lines: usize = 0;
        while (true) {
            const line = std.mem.trimEnd(u8, try r.takeDelimiterInclusive('\n'), "\r\n");
            if (line.len == 0) break;
            lines += 1;
            if (lines > 64) return error.UpgradeRefused;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const name = line[0..colon];
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "sec-websocket-accept")) {
                accept_count += 1;
                if (std.mem.eql(u8, value, &expected)) accepted = true;
            } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-protocol")) {
                proto_count += 1;
                if (subprotocol) |sp| {
                    if (std.mem.eql(u8, value, sp)) proto_ok = true;
                }
            }
        }
        if (accept_count != 1 or !accepted) return error.BadAccept;
        if (subprotocol != null) {
            if (proto_count != 1 or !proto_ok) return error.BadSubprotocol;
        } else if (proto_count != 0) {
            return error.BadSubprotocol;
        }
        return c;
    }

    /// Server side, on a connection an HTTP server already upgraded: frames go over `r` and
    /// `w`; the stream stays the caller's. `max_message` bounds what a peer can make us buffer.
    pub fn fromHttp(gpa: Allocator, io: Io, stream: Io.net.Stream, r: *Io.Reader, w: *Io.Writer, max_message: u64) !*Conn {
        const c = try gpa.create(Conn);
        c.* = .{
            .io = io,
            .stream = Stream.fromNet(stream),
            .reader = undefined,
            .writer = undefined,
            .http = .{ .r = r, .w = w },
            .owns_stream = false,
            .is_client = false,
            .max_message = max_message,
        };
        return c;
    }

    const deadline_fired: i64 = -1;

    /// Stop the deadline watcher, if one started. Before the stream is closed: it may shut it.
    pub fn stopWatcher(c: *Conn) void {
        if (c.watcher) |*w| w.cancel(c.io);
        c.watcher = null;
    }

    /// The deadline watcher: shuts the stream if a timed write is still going at its deadline.
    fn watch(c: *Conn) void {
        while (true) {
            c.watch_wake.reset();
            const d = c.deadline.load(.acquire);
            if (d == deadline_fired) return;
            if (d == 0) {
                c.watch_wake.wait(c.io) catch return; // stopped
                continue;
            }
            const now = Io.Clock.awake.now(c.io).toMilliseconds();
            if (now >= d) {
                // Only if that same write is still going: one that ended just now has cleared it.
                if (c.deadline.cmpxchgStrong(d, deadline_fired, .acq_rel, .acquire) == null) {
                    c.stream.shutdown(c.io, .both) catch {}; // best effort: it fails every read and write after
                    return;
                }
                continue;
            }
            c.watch_wake.waitTimeout(c.io, .{ .duration = .{ .raw = .fromMilliseconds(d - now), .clock = .awake } }) catch |e| switch (e) {
                error.Timeout => {},
                error.Canceled => return,
            };
        }
    }

    /// The socket error behind a failed read or write: `ReadFailed` and `WriteFailed` say only which
    /// side failed, and the socket's reader and writer keep why. Null when neither failed, and for a
    /// connection made by `fromHttp`, which reads and writes through the HTTP server's reader and
    /// writer (whose owner logs their cause).
    pub fn socketError(c: *const Conn) ?SocketError {
        if (c.http != null) return null;
        if (c.reader.streamErr()) |e| return e;
        if (c.writer.streamErr()) |e| return e;
        return null;
    }

    pub fn deinit(c: *Conn, gpa: Allocator) void {
        c.stopWatcher();
        if (c.owns_stream) c.stream.close(c.io);
        if (c.bufs) |b| gpa.destroy(b);
        gpa.destroy(c);
    }

    /// Send one frame (masked by a client), within `write_timeout_ms` if set. Safe to call from
    /// several tasks. A frame is written whole or not at all as far as cancellation goes: the
    /// task cannot be cancelled inside it (a half-written frame would corrupt every frame after
    /// it). An error from the stream can still leave part of a frame written: the connection is
    /// then unusable, and the caller must drop it.
    pub fn writeFrame(c: *Conn, op: Opcode, data: []const u8) !void {
        return c.writeFrameTimeout(op, data, c.write_timeout_ms);
    }

    /// As `writeFrame`, with its own deadline: if the frame is not written within `timeout_ms`
    /// (null: no deadline) of taking the write lock, the stream is shut, which fails this write
    /// (`error.WriteTimeout`) and every read and write after it, so the connection's owner drops
    /// it and reconnects. A peer that stops reading cannot hold a writer, or the tasks queued
    /// behind it, for longer. `error.ConcurrencyUnavailable` (no task for the connection's deadline
    /// watcher, on its first timed write) means nothing was written and the connection is unchanged.
    pub fn writeFrameTimeout(c: *Conn, op: Opcode, data: []const u8, timeout_ms: ?u32) !void {
        const old_protection = c.io.swapCancelProtection(.blocked);
        defer _ = c.io.swapCancelProtection(old_protection);
        c.write_mutex.lockUncancelable(c.io);
        defer c.write_mutex.unlock(c.io);
        const t = timeout_ms orelse return c.writeFrameLocked(op, data);
        if (c.watcher == null) {
            c.watcher = try c.io.concurrent(watch, .{c});
            c.watch_starts += 1;
        }
        const mine = @max(1, Io.Clock.awake.now(c.io).toMilliseconds() + t);
        // A connection whose deadline already fired is shut: this write would fail anyway.
        if (c.deadline.cmpxchgStrong(0, mine, .acq_rel, .acquire) != null) return error.WriteTimeout;
        c.watch_wake.set(c.io);
        const wrote = c.writeFrameLocked(op, data);
        // Clear it, unless the watcher fired first (then the stream is shut and this write failed).
        if (c.deadline.cmpxchgStrong(mine, 0, .acq_rel, .acquire) != null) return error.WriteTimeout;
        return wrote;
    }

    fn writeFrameLocked(c: *Conn, op: Opcode, data: []const u8) !void {
        std.debug.assert(@import("sync.zig").held(&c.write_mutex));
        const w = c.out();
        var mask: [4]u8 = .{ 0, 0, 0, 0 };
        if (c.is_client) c.io.random(&mask);
        var hdr: [14]u8 = undefined;
        const n = writeHeader(&hdr, op, data.len, mask, c.is_client);
        try w.writeAll(hdr[0..n]);

        if (!c.is_client) {
            try w.writeAll(data);
            try w.flush();
            return;
        }
        var chunk: [4096]u8 = undefined;
        var off: usize = 0;
        while (off < data.len) {
            const len = @min(chunk.len, data.len - off);
            for (0..len) |i| chunk[i] = data[off + i] ^ mask[(off + i) % 4];
            try w.writeAll(chunk[0..len]);
            off += len;
        }
        try w.flush();
    }

    fn countControl(c: *Conn) error{Protocol}!void {
        c.control_frames +|= 1;
        if (!c.control_rate.allowUpTo(Io.Clock.awake.now(c.io).toMilliseconds(), c.control_limit)) return error.Protocol;
    }

    /// Read one complete message, answering pings. Close frames are returned. The message's data is
    /// the caller's to free (with `gpa`).
    pub fn readMessage(c: *Conn, gpa: Allocator) !Message {
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(gpa);
        const op = try c.readInto(gpa, &buf);
        return .{ .opcode = op, .data = try buf.toOwnedSlice(gpa) };
    }

    /// A read buffer kept by the caller between messages; `readMessageInto` grows it as needed.
    /// Free it with `deinit` when done.
    pub const ReadBuffer = struct {
        list: std.ArrayList(u8) = .empty,

        /// A buffer that grew past this for one large message is released before the next read,
        /// rather than kept for the life of the connection.
        pub const keep_max = 256 * 1024;

        pub fn deinit(b: *ReadBuffer, gpa: Allocator) void {
            b.list.deinit(gpa);
        }
    };

    /// As `readMessage`, into `buf`, which is reused: the message's data is valid only until the
    /// next read into `buf` (or its `deinit`). Once the buffer has grown to the connection's usual
    /// message size, a read allocates nothing.
    pub fn readMessageInto(c: *Conn, gpa: Allocator, buf: *ReadBuffer) !Message {
        if (buf.list.capacity > ReadBuffer.keep_max) {
            buf.list.deinit(gpa);
            buf.list = .empty;
        }
        buf.list.clearRetainingCapacity();
        const op = try c.readInto(gpa, &buf.list);
        return .{ .opcode = op, .data = buf.list.items };
    }

    /// Read one complete message into `buf` (which starts empty), answering pings; its opcode.
    fn readInto(c: *Conn, gpa: Allocator, buf: *std.ArrayList(u8)) !Opcode {
        const r = c.in();
        var msg_op: ?Opcode = null;
        var frames: u32 = 0;
        while (true) {
            // The longest header is 14 bytes; peek progressively.
            var h: Header = undefined;
            var want: usize = 2;
            while (true) {
                const bytes = try r.peek(want);
                if (parseHeader(bytes, c.max_message - buf.items.len)) |ok| {
                    h = ok;
                    break;
                } else |err| switch (err) {
                    error.NeedMore => want += 2,
                    else => |e| return e,
                }
            }
            // RFC 6455 5.1: a client masks every frame it sends, a server masks none. A peer that
            // breaks the rule is not a browser (or is behind a proxy that must not see our data
            // as plain frames): close rather than guess.
            if (!c.is_client and !h.masked) return error.Protocol;
            if (c.is_client and h.masked) return error.Protocol;
            r.toss(h.size);
            const len: usize = @intCast(h.len);
            const op = h.opcode;
            if (!op.isControl()) {
                frames += 1;
                if (frames > max_frames_per_message) return error.Protocol; // a message made of endless empty fragments
            }
            if (op == .continuation and msg_op == null) return error.Protocol;
            if ((op == .text or op == .binary) and msg_op != null) return error.Protocol;

            const start = buf.items.len;
            try buf.resize(gpa, start + len);
            try r.readSliceAll(buf.items[start..]);
            if (h.masked) for (buf.items[start..], 0..) |*b, i| {
                b.* ^= h.mask[i % 4];
            };

            switch (op) {
                .ping => {
                    try c.countControl();
                    // A ping's payload is at most 125 bytes (`parseHeader` checks control frames).
                    var payload: [125]u8 = undefined;
                    const n = buf.items.len - start;
                    @memcpy(payload[0..n], buf.items[start..]);
                    buf.shrinkRetainingCapacity(start);
                    try c.writeFrame(.pong, payload[0..n]);
                    continue;
                },
                .pong => {
                    try c.countControl();
                    buf.shrinkRetainingCapacity(start);
                    continue;
                },
                .close => {
                    // The close frame's own payload is the message: drop what came before it.
                    std.mem.copyForwards(u8, buf.items[0 .. buf.items.len - start], buf.items[start..]);
                    buf.shrinkRetainingCapacity(buf.items.len - start);
                    return .close;
                },
                .continuation => {},
                else => msg_op = op,
            }
            if (h.fin) {
                const final_op = msg_op.?;
                if (final_op == .text and !std.unicode.utf8ValidateSlice(buf.items)) return error.InvalidUtf8;
                return final_op;
            }
        }
    }
};

test "parseHeader: short, medium and long lengths" {
    const t = std.testing;
    try t.expectError(error.NeedMore, parseHeader(&.{0x81}, 1 << 20));
    const h = try parseHeader(&.{ 0x81, 0x05 }, 1 << 20);
    try t.expect(h.fin and !h.masked and h.len == 5 and h.size == 2 and h.opcode == .text);
    const h2 = try parseHeader(&.{ 0x82, 126, 0x01, 0x00 }, 1 << 20);
    try t.expectEqual(@as(u64, 256), h2.len);
    try t.expectError(error.NeedMore, parseHeader(&.{ 0x82, 127, 0, 0 }, 1 << 20));
    const h3 = try parseHeader(&.{ 0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0 }, 1 << 20);
    try t.expectEqual(@as(u64, 65536), h3.len);
}

test "parseHeader: masked frame carries its mask" {
    const h = try parseHeader(&.{ 0x81, 0x83, 1, 2, 3, 4 }, 100);
    try std.testing.expect(h.masked);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &h.mask);
    try std.testing.expectEqual(@as(usize, 6), h.size);
}

test "parseHeader: rejects bad frames" {
    const t = std.testing;
    try t.expectError(error.Protocol, parseHeader(&.{ 0xC1, 0x00 }, 100)); // RSV1
    try t.expectError(error.Protocol, parseHeader(&.{ 0x83, 0x00 }, 100)); // reserved opcode
    try t.expectError(error.BadControl, parseHeader(&.{ 0x09, 0x00 }, 100)); // fragmented ping
    try t.expectError(error.BadControl, parseHeader(&.{ 0x89, 126, 0, 126 }, 1000)); // long ping
    try t.expectError(error.TooLarge, parseHeader(&.{ 0x82, 101 }, 100));
    try t.expectError(error.Protocol, parseHeader(&.{ 0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0 }, std.math.maxInt(u64)));
}

test "writeHeader round-trips through parseHeader" {
    const mask: [4]u8 = .{ 9, 8, 7, 6 };
    for ([_]usize{ 0, 5, 125, 126, 65535, 65536, 1 << 20 }) |len| {
        var out: [14]u8 = undefined;
        const n = writeHeader(&out, .binary, len, mask, true);
        const h = try parseHeader(out[0..n], 1 << 21);
        try std.testing.expectEqual(@as(u64, len), h.len);
        try std.testing.expect(h.masked and h.fin and h.opcode == .binary);
        try std.testing.expectEqualSlices(u8, &mask, &h.mask);
        try std.testing.expectEqual(n, h.size);
    }
}

test "acceptKey matches the RFC 6455 example" {
    const a = acceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &a);
}

/// A server-side connection over bytes in memory, for frame-level tests.
fn memConn(bytes: []const u8, out: *std.Io.Writer, r: *std.Io.Reader, is_client: bool) Conn {
    r.* = std.Io.Reader.fixed(bytes);
    return .{ .io = std.testing.io, .stream = undefined, .reader = undefined, .writer = undefined, .http = .{ .r = r, .w = out }, .owns_stream = false, .is_client = is_client, .max_message = 1 << 16 };
}

fn maskedFrame(al: std.mem.Allocator, op: u8, fin: bool, payload: []const u8) ![]u8 {
    const mask = [4]u8{ 0x11, 0x22, 0x33, 0x44 };
    var f: std.ArrayList(u8) = .empty;
    try f.append(al, (if (fin) @as(u8, 0x80) else 0) | op);
    try f.append(al, 0x80 | @as(u8, @intCast(payload.len)));
    try f.appendSlice(al, &mask);
    for (payload, 0..) |b, i| try f.append(al, b ^ mask[i % 4]);
    return f.toOwnedSlice(al);
}

test "a server refuses an unmasked frame, a client refuses a masked one" {
    const gpa = std.testing.allocator;
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var r: std.Io.Reader = undefined;
    // Unmasked text frame "hi" to a server.
    var server = memConn(&.{ 0x81, 0x02, 'h', 'i' }, &sink.writer, &r, false);
    try std.testing.expectError(error.Protocol, server.readMessage(gpa));
    // The same, masked: accepted.
    const ok = try maskedFrame(gpa, 0x1, true, "hi");
    defer gpa.free(ok);
    var server2 = memConn(ok, &sink.writer, &r, false);
    const m = try server2.readMessage(gpa);
    defer gpa.free(m.data);
    try std.testing.expectEqualStrings("hi", m.data);
    // A masked frame sent to a client (what a server must never do).
    const bad = try maskedFrame(gpa, 0x1, true, "hi");
    defer gpa.free(bad);
    var client = memConn(bad, &sink.writer, &r, true);
    try std.testing.expectError(error.Protocol, client.readMessage(gpa));
    var client2 = memConn(&.{ 0x81, 0x02, 'h', 'i' }, &sink.writer, &r, true);
    const m2 = try client2.readMessage(gpa);
    defer gpa.free(m2.data);
    try std.testing.expectEqualStrings("hi", m2.data);
}

/// A masked frame of any length (the 64-bit length form past 65535).
fn maskedFrameAny(al: std.mem.Allocator, op: u8, payload: []const u8) ![]u8 {
    const mask = [4]u8{ 0x5a, 0x01, 0xc3, 0x7e };
    var f: std.ArrayList(u8) = .empty;
    try f.append(al, 0x80 | op);
    if (payload.len < 126) {
        try f.append(al, 0x80 | @as(u8, @intCast(payload.len)));
    } else if (payload.len <= 0xffff) {
        try f.append(al, 0x80 | 126);
        try f.appendSlice(al, &std.mem.toBytes(std.mem.nativeToBig(u16, @intCast(payload.len))));
    } else {
        try f.append(al, 0x80 | 127);
        try f.appendSlice(al, &std.mem.toBytes(std.mem.nativeToBig(u64, payload.len)));
    }
    try f.appendSlice(al, &mask);
    for (payload, 0..) |b, i| try f.append(al, b ^ mask[i % 4]);
    return f.toOwnedSlice(al);
}

test "readMessageInto reuses its buffer, answers pings in between, and lets a grown buffer go" {
    const a = std.testing.allocator;
    var counting: @import("counting.zig").Counting = .{ .child = a };
    const gpa = counting.allocator();
    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(a);
    const big = try a.alloc(u8, ReadBufferKeep + 4096);
    defer a.free(big);
    @memset(big, 'x');
    for ([_]struct { op: u8, fin: bool, data: []const u8 }{
        .{ .op = 0x1, .fin = true, .data = "hello" },
        .{ .op = 0x1, .fin = false, .data = "ab" }, // a fragmented message with a ping inside it
        .{ .op = 0x9, .fin = true, .data = "p1" },
        .{ .op = 0x0, .fin = true, .data = "cd" },
    }) |fr| {
        const f = try maskedFrame(a, fr.op, fr.fin, fr.data);
        defer a.free(f);
        try bytes.appendSlice(a, f);
    }
    const bf = try maskedFrameAny(a, 0x2, big);
    defer a.free(bf);
    try bytes.appendSlice(a, bf);
    const cf = try maskedFrame(a, 0x8, true, &.{ 0x03, 0xe8, 'b', 'y', 'e' });
    defer a.free(cf);
    try bytes.appendSlice(a, cf);

    var sink: std.Io.Writer.Allocating = .init(a);
    defer sink.deinit();
    var r: std.Io.Reader = undefined;
    var c = memConn(bytes.items, &sink.writer, &r, false);
    c.max_message = 1 << 20;
    var buf: Conn.ReadBuffer = .{};
    defer buf.deinit(gpa);

    const m1 = try c.readMessageInto(gpa, &buf);
    try std.testing.expectEqualStrings("hello", m1.data);
    // The next message fits what the buffer has: no allocation, and the ping is answered.
    const before = counting.snap()[0];
    const m2 = try c.readMessageInto(gpa, &buf);
    try std.testing.expectEqual(Opcode.text, m2.opcode);
    try std.testing.expectEqualStrings("abcd", m2.data);
    try std.testing.expectEqual(before, counting.snap()[0]);
    try std.testing.expect(std.mem.indexOf(u8, sink.written(), "p1") != null); // the pong
    // One large message grows the buffer past what is kept; the read after it lets it go.
    const m3 = try c.readMessageInto(gpa, &buf);
    try std.testing.expectEqual(big.len, m3.data.len);
    try std.testing.expect(buf.list.capacity > Conn.ReadBuffer.keep_max);
    const m4 = try c.readMessageInto(gpa, &buf);
    try std.testing.expectEqual(Opcode.close, m4.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xe8, 'b', 'y', 'e' }, m4.data);
    try std.testing.expect(buf.list.capacity <= Conn.ReadBuffer.keep_max);
}

const ReadBufferKeep = Conn.ReadBuffer.keep_max;

test "a peer that floods pings, or sends endless empty fragments, is cut off" {
    const gpa = std.testing.allocator;
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var r: std.Io.Reader = undefined;
    // 300 masked pings at once: one past `max_control_per_second` is a protocol error.
    var pings: std.ArrayList(u8) = .empty;
    defer pings.deinit(gpa);
    for (0..300) |_| {
        const f = try maskedFrame(gpa, 0x9, true, "");
        defer gpa.free(f);
        try pings.appendSlice(gpa, f);
    }
    var c = memConn(pings.items, &sink.writer, &r, false);
    try std.testing.expectError(error.Protocol, c.readMessage(gpa));
    try std.testing.expectEqual(@as(u64, max_control_per_second + 1), c.control_frames);

    // A text frame then 5000 empty continuation frames, never finished.
    var frags: std.ArrayList(u8) = .empty;
    defer frags.deinit(gpa);
    const first = try maskedFrame(gpa, 0x1, false, "");
    defer gpa.free(first);
    try frags.appendSlice(gpa, first);
    for (0..5000) |_| {
        const f = try maskedFrame(gpa, 0x0, false, "");
        defer gpa.free(f);
        try frags.appendSlice(gpa, f);
    }
    var c2 = memConn(frags.items, &sink.writer, &r, false);
    try std.testing.expectError(error.Protocol, c2.readMessage(gpa));

    // Up to the limit, pings between real messages are fine, and data does not reset the count.
    var ok: std.ArrayList(u8) = .empty;
    defer ok.deinit(gpa);
    for (0..4) |_| {
        for (0..max_control_per_second / 4) |_| {
            const f = try maskedFrame(gpa, 0x9, true, "");
            defer gpa.free(f);
            try ok.appendSlice(gpa, f);
        }
        const t = try maskedFrame(gpa, 0x1, true, "x");
        defer gpa.free(t);
        try ok.appendSlice(gpa, t);
    }
    const one_more = try maskedFrame(gpa, 0xA, true, "");
    defer gpa.free(one_more);
    try ok.appendSlice(gpa, one_more);
    var c3 = memConn(ok.items, &sink.writer, &r, false);
    for (0..4) |_| {
        const m = try c3.readMessage(gpa);
        gpa.free(m.data);
    }
    try std.testing.expectError(error.Protocol, c3.readMessage(gpa)); // the 65th within a second
}

test "control frames are limited per second, not per run: an idle connection pinged forever is fine" {
    var rate: ControlRate = .{};
    // A ping every 20 ms (50 a second) for an hour of pings and no data.
    var t: i64 = 0;
    for (0..200_000) |_| {
        try std.testing.expect(rate.allow(t));
        t += 20;
    }
    // A burst: 64 in one millisecond pass, the 65th within the second does not, and a second later
    // the window has room again.
    var burst: ControlRate = .{};
    for (0..max_control_per_second) |_| try std.testing.expect(burst.allow(5000));
    try std.testing.expect(!burst.allow(5999));
    try std.testing.expect(burst.allow(6000));
    // In any one second, never more than the limit, whatever the spacing.
    var any: ControlRate = .{};
    var allowed: std.ArrayList(i64) = .empty;
    defer allowed.deinit(std.testing.allocator);
    var prng = std.Random.DefaultPrng.init(7);
    var now: i64 = 0;
    for (0..20_000) |_| {
        now += prng.random().uintLessThan(u32, 40);
        if (any.allow(now)) try allowed.append(std.testing.allocator, now);
    }
    var lo: usize = 0;
    for (allowed.items, 0..) |x, hi| {
        while (x - allowed.items[lo] >= 1000) lo += 1;
        try std.testing.expect(hi - lo + 1 <= max_control_per_second);
    }
}

test "peer check: only this user may serve Rex's socket" {
    try std.testing.expect(peerAllowed(501, 501));
    try std.testing.expect(!peerAllowed(0, 501)); // not even root
    try std.testing.expect(!peerAllowed(502, 501));
    try std.testing.expect(!peerAllowed(501, 0));
}

/// A listening local endpoint (unix socket under /tmp on POSIX, named pipe on Windows), for tests
/// that need a real stream pair.
const TestListener = struct {
    path_buf: [64]u8 = undefined,
    path: []const u8 = "",
    server: if (builtin.os.tag == .windows) pipe_win.PipeServer else Io.net.Server = undefined,

    fn init(l: *TestListener, gpa: Allocator, io: Io) !void {
        var rnd: [6]u8 = undefined;
        io.random(&rnd);
        if (comptime builtin.os.tag == .windows) {
            l.path = try std.fmt.bufPrint(&l.path_buf, "\\\\.\\pipe\\rweb-ws-test-{x}", .{rnd});
            l.server = try pipe_win.PipeServer.init(gpa, l.path);
        } else {
            l.path = try std.fmt.bufPrint(&l.path_buf, "/tmp/rweb-ws-test-{x}.sock", .{rnd});
            const addr = try Io.net.UnixAddress.init(l.path);
            l.server = try addr.listen(io, .{});
        }
    }

    fn accept(l: *TestListener, io: Io) !Stream {
        if (comptime builtin.os.tag == .windows) return Stream.fromPipe(try l.server.accept());
        return Stream.fromNet(try l.server.accept(io));
    }

    fn deinit(l: *TestListener, io: Io) void {
        if (comptime builtin.os.tag == .windows) {
            l.server.deinit();
        } else {
            l.server.deinit(io);
            Io.Dir.deleteFileAbsolute(io, l.path) catch {};
        }
    }
};

test "peer check: a socket served by this user passes" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var l: TestListener = .{};
    try l.init(gpa, io);
    defer l.deinit(io);
    const client = try connect(gpa, io, l.path, null);
    defer client.close(io);
    const server_side = try l.accept(io);
    defer server_side.close(io);
    if (comptime builtin.os.tag != .windows) {
        try std.testing.expectEqual(@as(?u32, myUid()), peerUid(client.net));
        try checkPeer(server_side.net);
    }
}

test "watchdog: one that fired fails the handshake, one stopped in time does not" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var l: TestListener = .{};
    try l.init(gpa, io);
    defer l.deinit(io);
    const client = try connect(gpa, io, l.path, null);
    defer client.close(io);
    const server_side = try l.accept(io);
    defer server_side.close(io);

    var early = try Watchdog.start(io, client, 10_000);
    try early.finish(io);
    early.stop(io); // stopping again, as a `defer` does, is fine

    var late = try Watchdog.start(io, client, 10);
    defer late.stop(io);
    try io.sleep(.fromMilliseconds(100), .awake); // a WELCOME read now would still succeed
    try std.testing.expectError(error.HandshakeTimeout, late.finish(io));
}

test "writeFrame: a task cancelled inside a frame still writes it whole" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var l: TestListener = .{};
    try l.init(gpa, io);
    defer l.deinit(io);
    const client_stream = try connect(gpa, io, l.path, null);
    const server_stream = try l.accept(io);

    var cbuf: [2][Conn.buf_len]u8 = undefined;
    var sbuf: [2][Conn.buf_len]u8 = undefined;
    var client: Conn = .{ .io = io, .stream = client_stream, .reader = undefined, .writer = undefined };
    client.reader = client_stream.reader(io, &cbuf[0]);
    client.writer = client_stream.writer(io, &cbuf[1]);
    defer client_stream.close(io);
    var server: Conn = .{ .io = io, .stream = server_stream, .reader = undefined, .writer = undefined, .is_client = false, .max_message = 8 << 20 };
    server.reader = server_stream.reader(io, &sbuf[0]);
    server.writer = server_stream.writer(io, &sbuf[1]);
    defer server_stream.close(io);

    // Far more than the socket buffers hold, so the write blocks until the other side reads.
    const payload = try gpa.alloc(u8, 4 << 20);
    defer gpa.free(payload);
    for (payload, 0..) |*b, i| b.* = @truncate(i *% 31);

    const T = struct {
        fn write(c: *Conn, data: []const u8) anyerror!void {
            try c.writeFrame(.binary, data);
        }
        fn read(c: *Conn, a: Allocator) anyerror!Message {
            try c.io.sleep(.fromMilliseconds(150), .awake); // the cancel arrives while the write is blocked
            return c.readMessage(a);
        }
    };
    var writer = try io.concurrent(T.write, .{ &client, payload });
    try io.sleep(.fromMilliseconds(50), .awake);
    var reader = try io.concurrent(T.read, .{ &server, gpa });
    const wrote = writer.cancel(io);
    // Without the protection the write stops part-way and the reader would wait forever.
    if (wrote) |_| {} else |_| client_stream.shutdown(io, .both) catch {};
    try wrote;
    const m = try reader.await(io);
    defer gpa.free(m.data);
    try std.testing.expectEqual(Opcode.binary, m.opcode);
    try std.testing.expectEqualSlices(u8, payload, m.data);
}

/// A connected client and server `Conn` over a fresh local stream pair, for tests.
const TestPair = struct {
    l: TestListener = .{},
    client: Conn = undefined,
    server: Conn = undefined,
    cbuf: [2][Conn.buf_len]u8 = undefined,
    sbuf: [2][Conn.buf_len]u8 = undefined,

    fn init(p: *TestPair, gpa: Allocator, io: Io) !void {
        try p.l.init(gpa, io);
        const cs = try connect(gpa, io, p.l.path, null);
        const ss = try p.l.accept(io);
        p.client = .{ .io = io, .stream = cs, .reader = undefined, .writer = undefined, .owns_stream = false };
        p.client.reader = cs.reader(io, &p.cbuf[0]);
        p.client.writer = cs.writer(io, &p.cbuf[1]);
        p.server = .{ .io = io, .stream = ss, .reader = undefined, .writer = undefined, .is_client = false, .owns_stream = false, .max_message = 8 << 20 };
        p.server.reader = ss.reader(io, &p.sbuf[0]);
        p.server.writer = ss.writer(io, &p.sbuf[1]);
    }

    fn deinit(p: *TestPair, io: Io) void {
        p.client.stopWatcher();
        p.server.stopWatcher();
        p.client.stream.close(io);
        p.server.stream.close(io);
        p.l.deinit(io);
    }
};

test "writeFrame: a peer that stops reading cannot hold a write past its deadline" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var p: TestPair = .{};
    try p.init(gpa, io);
    defer p.deinit(io);

    // Within its deadline, a frame goes through as before.
    p.client.write_timeout_ms = 10_000;
    try p.client.writeFrame(.text, "on time");
    const m = try p.server.readMessage(gpa);
    defer gpa.free(m.data);
    try std.testing.expectEqualStrings("on time", m.data);

    // The server stops reading; a frame far larger than the socket buffers blocks, and its
    // deadline shuts the stream instead of leaving the writer (and the write lock) held.
    const payload = try gpa.alloc(u8, 8 << 20);
    defer gpa.free(payload);
    @memset(payload, 'x');
    p.client.write_timeout_ms = 200;
    const t0 = Io.Clock.awake.now(io).toMilliseconds();
    try std.testing.expectError(error.WriteTimeout, p.client.writeFrame(.binary, payload));
    try std.testing.expect(Io.Clock.awake.now(io).toMilliseconds() - t0 < 5000);
    // The connection is shut: the next write fails at once, whatever its own deadline.
    try std.testing.expect(std.meta.isError(p.client.writeFrameTimeout(.text, "late", 60_000)));
    // One watcher did it all.
    try std.testing.expectEqual(@as(u32, 1), p.client.watch_starts);
    // And the peer sees the end of the stream after the part of the frame that got through.
    try std.testing.expect(std.meta.isError(p.server.readMessage(gpa)));
}

test "control frames: the limit can be raised (for the fuzzer), and a lowered one holds" {
    const gpa = std.testing.allocator;
    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var r: std.Io.Reader = undefined;
    var pings: std.ArrayList(u8) = .empty;
    defer pings.deinit(gpa);
    for (0..1000) |_| {
        const f = try maskedFrame(gpa, 0x9, true, "");
        defer gpa.free(f);
        try pings.appendSlice(gpa, f);
    }
    const t = try maskedFrame(gpa, 0x1, true, "after");
    defer gpa.free(t);
    try pings.appendSlice(gpa, t);
    // Raised: a thousand pings in a row, then the message.
    var c = memConn(pings.items, &sink.writer, &r, false);
    c.control_limit = std.math.maxInt(u32);
    const m = try c.readMessage(gpa);
    defer gpa.free(m.data);
    try std.testing.expectEqualStrings("after", m.data);
    try std.testing.expectEqual(@as(u64, 1000), c.control_frames);
    // Raised to a number: that many and no more in a second.
    var c2 = memConn(pings.items, &sink.writer, &r, false);
    c2.control_limit = 500;
    try std.testing.expectError(error.Protocol, c2.readMessage(gpa));
    try std.testing.expectEqual(@as(u64, 501), c2.control_frames);
    // Lowered below the default: the sliding window uses it.
    var c3 = memConn(pings.items, &sink.writer, &r, false);
    c3.control_limit = 3;
    try std.testing.expectError(error.Protocol, c3.readMessage(gpa));
    try std.testing.expectEqual(@as(u64, 4), c3.control_frames);
    var rate: ControlRate = .{};
    for (0..3) |_| try std.testing.expect(rate.allowUpTo(100, 3));
    try std.testing.expect(!rate.allowUpTo(1099, 3));
    try std.testing.expect(rate.allowUpTo(1100, 3));
}

test "live: control hello against a real Rex (needs REX_SOCKET)" {
    const gpa = std.testing.allocator;
    const sock = std.testing.environ.getAlloc(gpa, "REX_SOCKET") catch return error.SkipZigTest;
    defer gpa.free(sock);
    if (sock.len == 0) return error.SkipZigTest;
    const io = std.testing.io;
    const c = try Conn.connect(gpa, io, sock, "/api/control", "rex.control.v1");
    defer c.deinit(gpa);
    try c.writeFrame(.text, "{\"type\":\"hello\",\"api_revision\":18,\"api_min_revision\":18," ++
        "\"client\":{\"kind\":\"other\",\"platform\":\"web\",\"name\":\"rweb-test\",\"version\":\"0.0.1\"}}");
    const m = try c.readMessage(gpa);
    defer gpa.free(m.data);
    try std.testing.expectEqual(Opcode.text, m.opcode);
    try std.testing.expect(std.mem.indexOf(u8, m.data, "welcome") != null);
}

test "a connection carries no socket buffers unless it owns its socket" {
    // Every browser connection is made by `fromHttp` and reads and writes through the HTTP server's
    // buffers: it should not carry 128 KiB of its own besides.
    try std.testing.expect(@sizeOf(Conn) < 4096);
    var sink: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer sink.deinit();
    var r: std.Io.Reader = .fixed("");
    const c = try Conn.fromHttp(std.testing.allocator, std.testing.io, undefined, &r, &sink.writer, 1 << 16);
    defer c.deinit(std.testing.allocator);
    try std.testing.expect(c.bufs == null);
    // So it has no socket error of its own to tell: the HTTP server's reader and writer hold it.
    try std.testing.expect(c.socketError() == null);
}

test "socketError: a failed write names the socket's cause, not only WriteFailed" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var p: TestPair = .{};
    try p.init(gpa, io);
    defer p.deinit(io);
    try std.testing.expect(p.client.socketError() == null);
    // Writing on a socket shut for sending fails in the kernel, not in this code.
    try p.client.stream.shutdown(io, .send);
    try std.testing.expectError(error.WriteFailed, p.client.writeFrame(.text, "after shutdown"));
    try std.testing.expect(p.client.socketError() != null);
}

test "writeFrame: timed writes share one deadline watcher per connection" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var p: TestPair = .{};
    try p.init(gpa, io);
    defer p.deinit(io);
    p.client.write_timeout_ms = 50;
    // Many frames, each well within its deadline, and pauses longer than the deadline between
    // some: none is cut, and only one task was started for all of them.
    for (0..200) |i| {
        try p.client.writeFrame(.text, "tick");
        const m = try p.server.readMessage(gpa);
        gpa.free(m.data);
        if (i % 50 == 0) try io.sleep(.fromMilliseconds(80), .awake);
    }
    try std.testing.expectEqual(@as(u32, 1), p.client.watch_starts);
    // Untimed writes start none.
    try p.server.writeFrame(.text, "back");
    try std.testing.expectEqual(@as(u32, 0), p.server.watch_starts);
}

test "round 8: control frames do not trip max_frames_per_message or max_len, and text validates UTF-8" {
    const gpa = std.testing.allocator;
    // More than max_frames_per_message pings before a text frame must succeed (L3).
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(gpa);
    const ping = try maskedFrame(gpa, 0x9, true, "p");
    defer gpa.free(ping);
    for (0..max_frames_per_message + 10) |_| try stream.appendSlice(gpa, ping);
    const msg = try maskedFrame(gpa, 0x1, true, "ok");
    defer gpa.free(msg);
    try stream.appendSlice(gpa, msg);

    var sink: std.Io.Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var r: std.Io.Reader = undefined;
    var c = memConn(stream.items, &sink.writer, &r, false);
    c.control_limit = max_frames_per_message + 100;
    const m = try c.readMessage(gpa);
    defer gpa.free(m.data);
    try std.testing.expectEqual(Opcode.text, m.opcode);
    try std.testing.expectEqualStrings("ok", m.data);

    // Control frame payload <= 125 bytes is exempt from remaining data max_len.
    try std.testing.expectEqual(@as(u64, 4), (try parseHeader(&.{ 0x89, 0x04 }, 0)).len);
    try std.testing.expectError(error.TooLarge, parseHeader(&.{ 0x81, 0x04 }, 0));

    // Invalid UTF-8 in a text frame returns error.InvalidUtf8; binary accepts arbitrary bytes.
    const bad_txt = try maskedFrame(gpa, 0x1, true, &.{ 0xff, 0xfe });
    defer gpa.free(bad_txt);
    var c_bad = memConn(bad_txt, &sink.writer, &r, false);
    try std.testing.expectError(error.InvalidUtf8, c_bad.readMessage(gpa));

    const bin = try maskedFrame(gpa, 0x2, true, &.{ 0xff, 0xfe });
    defer gpa.free(bin);
    var c_bin = memConn(bin, &sink.writer, &r, false);
    const mb = try c_bin.readMessage(gpa);
    defer gpa.free(mb.data);
    try std.testing.expectEqual(Opcode.binary, mb.opcode);
    try std.testing.expectEqualSlices(u8, &.{ 0xff, 0xfe }, mb.data);
}
