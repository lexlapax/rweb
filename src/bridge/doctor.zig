//! `rweb doctor [tailscale|ssh] [options]`: checks a setup the way that command, with those options,
//! would use it, and says what to fix. It makes, changes and starts nothing: Rex is asked once, the
//! files and folders are checked as at startup without being made, the bridge's socket or port is
//! tried, and Tailscale is asked about the node and Serve (`tailscale status`, `tailscale serve
//! status`). A backend secret is compared, never printed.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const rex = @import("rex");
const cli = @import("cli.zig");
const layout = @import("layout.zig");
const server = @import("server.zig");
const xfer = @import("xfer.zig");
const sys = @import("sys.zig");
const main = @import("main.zig");
const build_options = @import("build_options");
const update = @import("update.zig");

/// The checks' results, written as they are made.
const Report = struct {
    w: *Io.Writer,
    passed: u32 = 0,
    warned: u32 = 0,
    failed: u32 = 0,

    fn ok(r: *Report, comptime fmt: []const u8, args: anytype) void {
        r.passed += 1;
        r.line("ok   ", fmt, args);
    }

    fn warn(r: *Report, comptime fmt: []const u8, args: anytype) void {
        r.warned += 1;
        r.line("note ", fmt, args);
    }

    fn fail(r: *Report, comptime fmt: []const u8, args: anytype) void {
        r.failed += 1;
        r.line("FAIL ", fmt, args);
    }

    fn line(r: *Report, mark: []const u8, comptime fmt: []const u8, args: anytype) void {
        r.w.print("  {s} " ++ fmt ++ "\n", .{mark} ++ args) catch {}; // an in-memory writer
    }

    /// Text from one of rweb's own explanations (several lines, each starting `rweb: ` or two
    /// spaces), indented under the check it belongs to.
    fn detail(r: *Report, text: []const u8) void {
        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
        while (it.next()) |l| {
            const t = if (std.mem.startsWith(u8, l, "rweb: ")) l["rweb: ".len..] else std.mem.trimStart(u8, l, " ");
            r.w.print("        {s}\n", .{t}) catch {}; // an in-memory writer
        }
    }
};

/// Run every check that applies to `parsed` and print the report on standard output. True when none
/// failed (notes do not count).
pub fn run(gpa: Allocator, arena: Allocator, io: Io, parsed: cli.Parsed, env_map: *std.process.Environ.Map) !bool {
    var out: Io.Writer.Allocating = .init(arena);
    var r: Report = .{ .w = &out.writer };
    const what = switch (parsed.command) {
        .tailscale => "rweb tailscale",
        .ssh => "rweb ssh",
        .advanced => "rweb with these options",
    };
    try out.writer.print("rweb doctor: checking {s} (rweb {s})\n", .{ what, build_options.version });

    try checkRex(gpa, arena, io, parsed, env_map, &r);
    const secret = try checkSecrets(arena, io, parsed, &r);
    try checkUploads(arena, io, parsed, &r);
    try checkBridge(gpa, arena, io, parsed, &r);
    if (parsed.command == .tailscale or parsed.owner_from_tailscale or parsed.detect_own_addresses)
        try checkTailscale(arena, io, parsed, secret, &r);
    if (parsed.update_check) try checkRelease(gpa, io, &r);
    if (parsed.command == .ssh) {
        var ub: [256]u8 = undefined;
        var hb: [256]u8 = undefined;
        var buf: [2048]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        switch (parsed.listen) {
            .unix => |path| layout.sshNextStep(&w, path, parsed.ssh_port, main.accountName(&ub) orelse "", sys.hostname(&hb) orelse "", parsed.token_file) catch {},
            .tcp => |port| layout.sshNextStepTcp(&w, port, parsed.ssh_port, main.accountName(&ub) orelse "", sys.hostname(&hb) orelse "", parsed.token_file) catch {},
        }
        try out.writer.writeAll("\nThe tunnel, from your laptop:\n");
        r.detail(w.buffered());
    }

    try out.writer.print("rweb doctor: {d} passed, {d} {s}, {d} failed\n", .{ r.passed, r.warned, if (r.warned == 1) "note" else "notes", r.failed });
    std.Io.File.stdout().writeStreamingAll(io, out.written()) catch {}; // nothing to do if stdout is gone
    return r.failed == 0;
}

fn checkRex(gpa: Allocator, arena: Allocator, io: Io, parsed: cli.Parsed, env_map: *std.process.Environ.Map, r: *Report) !void {
    var finder = try main.RexFinder.init(arena, io, env_map, parsed.rex_socket);
    var where_buf: [1024]u8 = undefined;
    var where: Io.Writer = .fixed(&where_buf);
    finder.describe(&where) catch {};
    const why: anyerror = blk: {
        const path = finder.socket() orelse break :blk error.RexSocketNotFound;
        const ctl = rex.control.Control.open(gpa, io, .{ .socket_path = path, .client_name = "rweb-doctor", .client_version = build_options.version, .reconnect = false }) catch |e| break :blk e;
        defer ctl.close();
        return r.ok("Rex answers at {s}, API revision {d} (rweb speaks {d} to {d})", .{ path, ctl.revision, rex.control.api_min_supported, rex.control.api_max_supported });
    };
    if (why == error.OutOfMemory) return error.OutOfMemory;
    var buf: [1200]u8 = undefined;
    r.fail("{s}", .{main.rexProblem(&buf, why, where.buffered())});
}

/// The backend secret and token files. Returns the backend secret, for matching the Serve target.
fn checkSecrets(arena: Allocator, io: Io, parsed: cli.Parsed, r: *Report) !?[]const u8 {
    var secret: ?[]const u8 = null;
    if (parsed.backend_secret_file) |path| {
        secret = checkSecretFile(arena, io, r, "the backend secret", path, xfer.min_secret_len, parsed.make_backend_secret, .{ .item_option = "--backend-secret-file", .folder_option = if (parsed.make_backend_secret) "--config-dir" else null, .made_by_rweb = parsed.make_backend_secret });
    }
    if (parsed.token_file) |path| {
        _ = checkSecretFile(arena, io, r, "the token", path, cli.min_token_len, parsed.make_token_file, .{ .item_option = "--token-file", .folder_option = if (parsed.make_token_file) "--config-dir" else null, .made_by_rweb = parsed.make_token_file });
    }
    if (parsed.token != null) r.warn("--token is on the command line, where every user can read it; use --token-file", .{});
    return secret;
}

fn checkSecretFile(arena: Allocator, io: Io, r: *Report, what: []const u8, path: []const u8, min_len: usize, made_by_rweb: bool, hints: xfer.Hints) ?[]const u8 {
    var problem: xfer.Problem = .{};
    const text = main.readSecretFile(arena, io, path, min_len, true, &problem) catch |e| {
        if (e == error.FileNotFound and made_by_rweb) {
            r.warn("{s} ({s}) is not there yet; rweb makes it when it starts", .{ what, path });
            return null;
        }
        r.fail("{s} ({s})", .{ what, path });
        var buf: [2048]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        layout.explain(&w, what, path, e, &problem, hints) catch {};
        r.detail(w.buffered());
        return null;
    };
    r.ok("{s}: {s} is private and long enough", .{ what, path });
    return text;
}

fn checkUploads(arena: Allocator, io: Io, parsed: cli.Parsed, r: *Report) !void {
    if (!parsed.enable_file_transfer) return;
    const dir = parsed.upload_dir orelse return r.ok("file transfer: downloads on, uploads off", .{});
    var problem: xfer.Problem = .{};
    const up = xfer.openUploadDir(arena, io, dir, false, &problem) catch |e| {
        if (e == error.FileNotFound) return r.warn("the upload folder {s} is not there yet; rweb makes it when it starts", .{dir});
        r.fail("the upload folder {s}", .{dir});
        var buf: [2048]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        layout.explain(&w, "the upload folder", dir, e, &problem, .{ .item_option = "--upload-dir" }) catch {};
        return r.detail(w.buffered());
    };
    up.dir.close(io);
    up.parts.close(io);
    r.ok("the upload folder {s} is ours alone", .{dir});
}

fn checkBridge(gpa: Allocator, arena: Allocator, io: Io, parsed: cli.Parsed, r: *Report) !void {
    switch (parsed.listen) {
        .unix => |path| {
            var problem: xfer.Problem = .{};
            const state = server.checkSocket(gpa, io, path, &problem) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                r.fail("the socket's folder, for {s}", .{path});
                var buf: [2048]u8 = undefined;
                var w: Io.Writer = .fixed(&buf);
                layout.explain(&w, "the socket", path, e, &problem, .{ .item_option = "--listen-unix" }) catch {};
                return r.detail(w.buffered());
            };
            switch (state) {
                .listening => r.ok("a bridge is listening on unix:{s}", .{path}),
                .missing_folder, .no_socket => r.fail("no bridge is running: nothing at unix:{s}. Start rweb (or its service)", .{path}),
                .stale => r.fail("unix:{s} is left from a bridge that stopped; nothing answers. Start rweb (or its service)", .{path}),
                .not_a_socket => r.fail("{s} is not a socket; rweb will not start there. Remove it, or choose another path", .{path}),
            }
        },
        .tcp => |port| {
            switch (probeTcpBridge(io, port)) {
                .rweb => r.ok("a bridge is listening on 127.0.0.1:{d}", .{port}),
                .other => r.fail("something else is listening on 127.0.0.1:{d} (did not answer with rweb's HTTP headers); check which process holds the port", .{port}),
                .none => r.fail("no bridge is running: nothing answers on 127.0.0.1:{d}. Start rweb (or its service)", .{port}),
            }
        },
    }
    _ = arena;
}

const TcpProbe = enum { rweb, other, none };

/// Connect to 127.0.0.1:`port`, send a minimal HTTP GET with a short deadline, and verify that the
/// response carries rweb's security headers (`x-frame-options: DENY` and
/// `content-security-policy:`) so another program squatting the port is not misreported as rweb.
fn probeTcpBridge(io: Io, port: u16) TcpProbe {
    const addr: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    const conn = addr.connect(io, .{ .mode = .stream }) catch return .none;
    defer conn.close(io);

    // Watchdog: shut down the socket if the listener stalls instead of answering HTTP.
    var done = std.atomic.Value(bool).init(false);
    var dog = io.concurrent(struct {
        fn run(i: Io, s: Io.net.Stream, flag: *std.atomic.Value(bool)) void {
            i.sleep(.fromMilliseconds(1_500), .awake) catch return;
            if (!flag.load(.acquire)) sys.shutdownStream(i, s);
        }
    }.run, .{ io, conn, &done }) catch null;
    defer if (dog) |*d| {
        done.store(true, .release);
        d.cancel(io);
    };

    var wbuf: [256]u8 = undefined;
    var w = conn.writer(io, &wbuf);
    w.interface.print("GET / HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n", .{port}) catch return .other;
    w.interface.flush() catch return .other;

    var rbuf: [2048]u8 = undefined;
    var r = conn.reader(io, &rbuf);
    var resp: [2048]u8 = undefined;
    var n: usize = 0;
    while (n < resp.len) {
        const line = r.interface.takeDelimiterInclusive('\n') catch break;
        const take = @min(line.len, resp.len - n);
        @memcpy(resp[n .. n + take], line[0..take]);
        n += take;
        if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
    }
    return if (looksLikeRwebHttpHead(resp[0..n])) .rweb else .other;
}

/// Whether an HTTP response head starts with HTTP/1.x and carries rweb's security headers. Pure.
pub fn looksLikeRwebHttpHead(head: []const u8) bool {
    if (!std.mem.startsWith(u8, head, "HTTP/1.")) return false;
    var has_xfo = false;
    var has_csp = false;
    var lines = std.mem.splitScalar(u8, head, '\n');
    _ = lines.next(); // status line
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) break;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "x-frame-options") and std.ascii.eqlIgnoreCase(val, "DENY")) has_xfo = true;
        if (std.ascii.eqlIgnoreCase(name, "content-security-policy") and std.mem.indexOf(u8, val, "default-src 'none'") != null) has_csp = true;
    }
    return has_xfo and has_csp;
}

fn checkTailscale(arena: Allocator, io: Io, parsed: cli.Parsed, secret: ?[]const u8, r: *Report) !void {
    const candidates = main.tailscaleCandidates(builtin.os.tag);
    const ts = switch (main.chooseTailscale(parsed.tailscale, candidates, main.SystemProbe{ .arena = arena, .io = io }, main.systemProbe)) {
        .ok => |p| p,
        .none => return r.fail("Tailscale: no tailscale program in the places rweb looks; install it, or pass --tailscale PATH", .{}),
        .refused => |ref| {
            r.fail("Tailscale: the program at {s}", .{ref.path});
            var buf: [2048]u8 = undefined;
            var w: Io.Writer = .fixed(&buf);
            layout.explain(&w, "the tailscale program", ref.path, ref.why, &ref.problem, .{ .item_option = "--tailscale" }) catch {};
            return r.detail(w.buffered());
        },
    };

    const status = main.runTailscale(arena, io, &.{ ts, "status", "--json" }) catch |e|
        return failedRun(r, "Tailscale: `{s} status`", ts, e);
    if (status.term != .exited or status.term.exited != 0)
        return r.fail("Tailscale: `{s} status` failed; is tailscaled running?", .{ts});
    const node = parseStatus(arena, status.stdout) catch
        return r.fail("Tailscale: `{s} status --json` gave something rweb cannot read", .{ts});
    if (!std.mem.eql(u8, node.backend_state, "Running"))
        return r.fail("Tailscale is not connected (state {f}): sign in with `tailscale up` or the Tailscale app", .{tsText(node.backend_state)});
    const dns = node.dns_name orelse return r.fail("Tailscale: this node has no MagicDNS name; turn on MagicDNS for the tailnet", .{});
    if (node.tagged) {
        if (parsed.owner_from_tailscale)
            r.fail("Tailscale: {f} is a tagged device, so it has no owner login; pass --owner LOGIN and --allow-host {f}", .{ tsText(dns), tsText(dns) })
        else
            r.ok("Tailscale: {f}, a tagged device (the owner is named with --owner)", .{tsText(dns)});
    } else if (main.ownerFromStatus(arena, status.stdout)) |login| {
        r.ok("Tailscale: {f}, signed in as {f} ({s})", .{ tsText(dns), tsText(login), ts });
    } else |_| r.ok("Tailscale: {f} ({s})", .{ tsText(dns), ts });
    if (node.cert_domains == 0)
        r.fail("Tailscale: HTTPS certificates are off for the tailnet; turn them on (admin console, DNS, HTTPS Certificates)", .{})
    else
        r.ok("Tailscale: HTTPS certificates are on", .{});

    if (parsed.command != .tailscale) return;
    const target: Target = switch (parsed.listen) {
        .unix => |p| .{ .unix = p },
        .tcp => |port| .{ .tcp = .{ .port = port, .secret = secret } },
    };
    const serve = main.runTailscale(arena, io, &.{ ts, "serve", "status", "--json" }) catch |e|
        return failedRun(r, "Tailscale Serve: `{s} serve status`", ts, e);
    if (serve.term != .exited or serve.term.exited != 0)
        return r.fail("Tailscale Serve: `{s} serve status` failed", .{ts});
    const found = findServe(arena, serve.stdout, target) catch
        return r.fail("Tailscale Serve: `{s} serve status --json` gave something rweb cannot read", .{ts});
    switch (found) {
        .entry => |e| {
            if (e.funnel) r.fail("Tailscale Serve: https://{f}/ also has Funnel on, which opens it to the internet; rweb refuses those requests, but turn Funnel off: tailscale funnel --https={f} off", .{ tsText(e.host_port), tsText(portOf(e.host_port)) }) else r.ok("Tailscale Serve: https://{f}/ forwards to this bridge", .{tsText(e.host_port)});
        },
        .old_secret => |hp| r.fail("Tailscale Serve: https://{f}/ forwards to 127.0.0.1 with another secret than {s}; run the `tailscale serve` line below again", .{ tsText(hp), parsed.backend_secret_file orelse "the backend secret file" }),
        .none => r.fail("Tailscale Serve: nothing forwards to this bridge", .{}),
    }
    if (found != .entry) {
        var buf: [4096]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        const on: layout.Served = switch (parsed.listen) {
            .unix => |p| .{ .unix = p },
            .tcp => |p| .{ .tcp = p },
        };
        layout.tailscaleNextStep(&w, on, parsed.backend_secret_file, dns) catch {};
        r.detail(w.buffered());
    }
}

/// Text from Tailscale's answers (names, logins, states), printed so that no control byte in it reaches
/// the terminal (`xfer.Clean`): a wrapper named with --tailscale, or a login, could carry one.
fn tsText(s: []const u8) xfer.Clean {
    return .{ .s = s };
}

/// A `tailscale` run that failed, said in words where rweb knows them (the spawn's own errors are
/// many and are named as they are).
fn failedRun(r: *Report, comptime what: []const u8, ts: []const u8, e: anyerror) void {
    if (e == error.Timeout) return r.fail(what ++ " did not answer within 10 s", .{ts});
    if (e == error.StreamTooLong) return r.fail(what ++ " wrote more than rweb reads (1 MiB)", .{ts});
    r.fail(what ++ " could not be run ({t})", .{ ts, e });
}

/// Whether a newer rweb is released, asked once (`update.checkOnce`), and how to upgrade this one.
fn checkRelease(gpa: Allocator, io: Io, r: *Report) !void {
    const current = update.Version.parse(build_options.version) orelse return;
    const latest = update.checkOnce(gpa, io, update.latest_url, current) catch |e| {
        if (e == error.OutOfMemory) return error.OutOfMemory;
        return r.warn("could not ask GitHub for rweb's latest release: {s}; it is asked again next time", .{update.errorText(e)});
    } orelse return r.warn("GitHub names no released version of rweb", .{});
    if (!latest.newerThan(current)) return r.ok("rweb {f} is the latest release", .{current});
    var pbuf: [4096]u8 = undefined;
    const path = if (std.process.executablePath(io, &pbuf)) |n| pbuf[0..n] else |_| "";
    r.warn("rweb {f} is available (this is {f}): {s}{f}", .{ latest, current, update.release_page, latest });
    r.detail(upgradeHow(path));
}

/// How to upgrade an rweb installed at `path`.
pub fn upgradeHow(path: []const u8) []const u8 {
    if (std.mem.indexOf(u8, path, "/Cellar/rweb/") != null or std.mem.startsWith(u8, path, "/opt/homebrew/") or
        std.mem.startsWith(u8, path, "/home/linuxbrew/.linuxbrew/") or std.mem.startsWith(u8, path, "/usr/local/Cellar/"))
        return "upgrade with Homebrew: brew upgrade rweb, then brew services restart rweb";
    if (std.mem.eql(u8, path, "/usr/bin/rweb"))
        return "upgrade the package (Arch: your AUR helper, such as yay -Syu rweb-bin), then systemctl --user restart rweb";
    return "download the release's archive, check its signature, and install it over this one (the user guide, section 11)";
}

fn portOf(host_port: []const u8) []const u8 {
    const c = std.mem.lastIndexOfScalar(u8, host_port, ':') orelse return "443";
    return host_port[c + 1 ..];
}

// ---- what Tailscale says, read (pure, tested) ----

pub const Node = struct {
    backend_state: []const u8,
    dns_name: ?[]const u8,
    tagged: bool,
    cert_domains: usize,
};

/// The parts of `tailscale status --json` doctor looks at.
pub fn parseStatus(arena: Allocator, json: []const u8) !Node {
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{});
    if (v != .object) return error.BadStatus;
    const o = v.object;
    const state = o.get("BackendState") orelse return error.BadStatus;
    if (state != .string) return error.BadStatus;
    var node: Node = .{ .backend_state = state.string, .dns_name = null, .tagged = false, .cert_domains = 0 };
    if (o.get("CertDomains")) |c| if (c == .array) {
        node.cert_domains = c.array.items.len;
    };
    if (o.get("Self")) |self| if (self == .object) {
        if (self.object.get("DNSName")) |d| if (d == .string) {
            const name = std.mem.trimEnd(u8, d.string, ".");
            if (name.len > 0) node.dns_name = name;
        };
        if (self.object.get("Tags")) |t| if (t == .array and t.array.items.len > 0) {
            node.tagged = true;
        };
    };
    return node;
}

/// Where the bridge listens, as a Serve target names it.
pub const Target = union(enum) {
    unix: []const u8,
    tcp: struct { port: u16, secret: ?[]const u8 },
};

pub const Found = union(enum) {
    /// A handler forwards to the bridge, at `host_port` (`name:port`); `funnel` when Funnel is on there.
    entry: struct { host_port: []const u8, funnel: bool },
    /// A handler forwards to the bridge's port with a first path segment that is not the secret.
    old_secret: []const u8,
    none,
};

/// Which Serve handler, in `tailscale serve status --json`, forwards to `target`.
pub fn findServe(arena: Allocator, json: []const u8, target: Target) !Found {
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{});
    if (v != .object) return error.BadServe;
    var old: ?[]const u8 = null;
    const web = v.object.get("Web") orelse return .none;
    if (web != .object) return error.BadServe;
    var it = web.object.iterator();
    while (it.next()) |site| {
        if (site.value_ptr.* != .object) continue;
        const handlers = site.value_ptr.object.get("Handlers") orelse continue;
        if (handlers != .object) continue;
        var hit = handlers.object.iterator();
        while (hit.next()) |h| {
            if (h.value_ptr.* != .object) continue;
            const proxy = h.value_ptr.object.get("Proxy") orelse continue;
            if (proxy != .string) continue;
            switch (matchProxy(proxy.string, target)) {
                .yes => return .{ .entry = .{ .host_port = site.key_ptr.*, .funnel = funnelOn(v.object, site.key_ptr.*) } },
                .other_secret => old = site.key_ptr.*,
                .no => {},
            }
        }
    }
    return if (old) |hp| .{ .old_secret = hp } else .none;
}

fn funnelOn(top: std.json.ObjectMap, host_port: []const u8) bool {
    const f = top.get("AllowFunnel") orelse return false;
    if (f != .object) return false;
    const on = f.object.get(host_port) orelse return false;
    return on == .bool and on.bool;
}

const Match = enum { yes, other_secret, no };

fn matchProxy(proxy: []const u8, target: Target) Match {
    switch (target) {
        .unix => |path| {
            const p = if (std.mem.startsWith(u8, proxy, "unix:")) proxy["unix:".len..] else return .no;
            return if (std.mem.eql(u8, p, path)) .yes else .no;
        },
        .tcp => |t| {
            var buf: [32]u8 = undefined;
            for ([_][]const u8{ "http://127.0.0.1", "http://localhost" }) |host| {
                const prefix = std.fmt.bufPrint(&buf, "{s}:{d}", .{ host, t.port }) catch return .no;
                if (!std.mem.startsWith(u8, proxy, prefix)) continue;
                const rest = std.mem.trimEnd(u8, proxy[prefix.len..], "/");
                if (rest.len > 0 and rest[0] != '/') continue; // a longer port number
                const secret = t.secret orelse return .yes; // not read: the port is what can be checked
                if (rest.len > 1 and @import("access.zig").constantTimeEql(rest[1..], secret)) return .yes;
                return .other_secret;
            }
            return .no;
        },
    }
}

// ---- tests ----

const testing = std.testing;

test "doctor reads tailscale status: state, name, tags, certificates" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const n = try parseStatus(a,
        \\{"BackendState":"Running","CertDomains":["box.example.ts.net"],
        \\ "Self":{"DNSName":"box.example.ts.net.","Tags":null,"UserID":1}}
    );
    try testing.expectEqualStrings("Running", n.backend_state);
    try testing.expectEqualStrings("box.example.ts.net", n.dns_name.?);
    try testing.expect(!n.tagged and n.cert_domains == 1);
    const t = try parseStatus(a,
        \\{"BackendState":"NeedsLogin","CertDomains":null,"Self":{"DNSName":"","Tags":["tag:gateway"]}}
    );
    try testing.expect(t.tagged and t.dns_name == null and t.cert_domains == 0);
    try testing.expectError(error.BadStatus, parseStatus(a, "[]"));
    try testing.expectError(error.BadStatus, parseStatus(a, "{\"Self\":{}}"));
}

test "doctor finds the Serve handler that forwards to the bridge, and Funnel on it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const json =
        \\{"TCP":{"443":{"HTTPS":true},"12443":{"HTTPS":true}},
        \\ "Web":{"box.example.ts.net:12443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:7317"}}},
        \\        "box.example.ts.net:443":{"Handlers":{"/":{"Proxy":"unix:/run/user/1000/rweb/bridge.sock"}}}},
        \\ "AllowFunnel":{"box.example.ts.net:12443":true}}
    ;
    const f = try findServe(a, json, .{ .unix = "/run/user/1000/rweb/bridge.sock" });
    try testing.expectEqualStrings("box.example.ts.net:443", f.entry.host_port);
    try testing.expect(!f.entry.funnel);
    try testing.expect(try findServe(a, json, .{ .unix = "/run/user/1000/rweb/ssh.sock" }) == .none);
    // A port behind a secret: the right secret, another, a longer port, Funnel.
    const mac =
        \\{"Web":{"mac.example.ts.net:12443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:7695/s3cret"}}}},
        \\ "AllowFunnel":{"mac.example.ts.net:12443":true}}
    ;
    const ok = try findServe(a, mac, .{ .tcp = .{ .port = 7695, .secret = "s3cret" } });
    try testing.expect(ok.entry.funnel);
    try testing.expectEqualStrings("mac.example.ts.net:12443", (try findServe(a, mac, .{ .tcp = .{ .port = 7695, .secret = "other" } })).old_secret);
    try testing.expect(try findServe(a, mac, .{ .tcp = .{ .port = 769, .secret = "s3cret" } }) == .none);
    try testing.expect(try findServe(a, mac, .{ .tcp = .{ .port = 7695, .secret = null } }) == .entry);
    try testing.expect(try findServe(a, "{}", .{ .unix = "/x" }) == .none);
    try testing.expectError(error.BadServe, findServe(a, "{\"Web\":[]}", .{ .unix = "/x" }));
    try testing.expectEqualStrings("12443", portOf("mac.example.ts.net:12443"));
}

test "doctor says how to upgrade by where rweb is installed" {
    try testing.expect(std.mem.indexOf(u8, upgradeHow("/opt/homebrew/Cellar/rweb/0.2.0/bin/rweb"), "brew upgrade") != null);
    try testing.expect(std.mem.indexOf(u8, upgradeHow("/home/linuxbrew/.linuxbrew/Cellar/rweb/0.2.0/bin/rweb"), "brew upgrade") != null);
    try testing.expect(std.mem.indexOf(u8, upgradeHow("/usr/bin/rweb"), "rweb-bin") != null);
    try testing.expect(std.mem.indexOf(u8, upgradeHow("/home/me/.local/bin/rweb"), "archive") != null);
}

test "doctor prints Tailscale's text without control characters" {
    var buf: [64]u8 = undefined;
    const got = try std.fmt.bufPrint(&buf, "{f}", .{tsText("box\x1b]0;owned\x07.example.ts.net\x9b2J")});
    try std.testing.expectEqualStrings("box?]0;owned?.example.ts.net?2J", got);
}
