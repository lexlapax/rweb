//! Who may talk to the bridge. Pure: a request's facts go in, a decision comes out, so each
//! refusal can be tested (and shown to refuse) without a network.
//!
//! The bridge has the owner's full Rex access, so it authenticates every request itself:
//!
//! - On a unix socket only the peer `tailscaled` runs as (uid 0), or the bridge's own uid in
//!   tests, may connect at all.
//! - A request carrying `Tailscale-Funnel-Request` came from the public internet: refused.
//! - `Tailscale-User-Login` must be the configured owner. Serve strips client-supplied copies of
//!   it, but a loopback TCP listener cannot tell Serve from another local process, so there the
//!   owner rule stands only behind a backend secret (`--backend-secret-file`: a secret first path
//!   segment that only Serve's configuration knows), checked in `server.zig` before this module.
//! - `X-Forwarded-For` naming one of this node's own Tailscale addresses means a local process
//!   asked Serve for the node's name and got the owner's identity: refused unless the machine's
//!   setting allows it (single-user hosts). Addresses are compared as addresses, not as text
//!   (`::ffff:100.64.0.5` is `100.64.0.5`), and while the rule is on, a request with no
//!   `X-Forwarded-For`, or one that is not an address, is refused too.
//! - A security-relevant header that appears twice is ambiguous (which one did the proxy set?):
//!   refused.
//! - With `allowed_hosts`, the authority every request asked for must be one of them, so a page
//!   reaching the bridge through a rebound DNS name gets nothing. Behind Serve (an owner rule) that is
//!   `X-Forwarded-Host`, which Serve sets; with no proxy in front (token only) it is `Host`, and an
//!   `X-Forwarded-Host` is not read, since anyone could have sent it (`requestHost`).
//! - A WebSocket upgrade or a PUT must carry the page's own `Origin`: the scheme the configuration
//!   says pages are served over (HTTPS behind Serve, HTTP on loopback or an SSH tunnel: `pageScheme`),
//!   the same host name and the same port, a missing port being the scheme's default
//!   (`originMatches`). So neither a page on another site nor a plain-HTTP page on port 80 of the
//!   same name can open one.
//! - A test or loopback deployment may also require a shared token.

const std = @import("std");

pub const Config = struct {
    /// Required `Tailscale-User-Login`. Null only when `token` is set (a local test server).
    owner: ?[]const u8 = null,
    /// Required shared secret, in the `rweb-token` header or the `token` query parameter.
    token: ?[]const u8 = null,
    /// This node's own Tailscale addresses, parsed once where they enter (`parseAddress`), so a request
    /// compares bytes and an address that does not parse cannot reach the rule.
    own_addresses: []const Ip = &.{},
    allow_own_address: bool = false,
    /// The own addresses are read from Tailscale while running, and have not been confirmed for too
    /// long (`server.Options.own_address_max_age_ms`): the node may have a new address that is not on
    /// the list, so the rule cannot be applied and every request it would judge is refused.
    own_addresses_stale: bool = false,
    /// For a unix listener: the peer uids allowed. Null for a TCP listener (no peer check).
    allowed_peer_uids: ?[]const u32 = null,
    /// Host names (without port) a request may be for. Empty: not checked.
    allowed_hosts: []const []const u8 = &.{},
};

pub const Header = struct { name: []const u8, value: []const u8 };

pub const Request = struct {
    /// Peer uid of the unix-socket connection, if there is one and it could be read.
    peer_uid: ?u32 = null,
    headers: []const Header,
    /// The `token` query parameter, already extracted.
    query_token: ?[]const u8 = null,
    is_websocket_upgrade: bool = false,
    /// A request that changes something (PUT): it needs a matching `Origin`, like a WebSocket.
    requires_origin: bool = false,

    pub fn header(r: Request, name: []const u8) ?[]const u8 {
        for (r.headers) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        return null;
    }
};

pub const Refusal = enum {
    /// Neither an owner nor a token is configured.
    unconfigured,
    wrong_peer,
    funnel,
    no_identity,
    wrong_user,
    own_address,
    no_origin,
    bad_origin,
    bad_token,
    ambiguous_header,
    bad_host,
    no_forwarded_for,
    bad_forwarded_for,
    /// One of the configured own addresses is not an address: the rule cannot be applied.
    /// The own addresses could not be confirmed with Tailscale for too long: the rule cannot be applied.
    own_addresses_stale,
    /// Token mode, and the request carries no token at all (header, query or cookie).
    no_token,
    /// A token in the header or the query, sent by a page of another origin (`Origin`, or
    /// `Sec-Fetch-Site` other than `same-origin` or `none`): never compared, never counted.
    cross_site_token,

    pub fn text(r: Refusal) []const u8 {
        return switch (r) {
            .unconfigured => "access is not configured",
            .wrong_peer => "peer not allowed",
            .funnel => "public (Funnel) requests are refused",
            .no_identity => "no Tailscale identity",
            .wrong_user => "not the owner",
            .own_address => "request from this node's own address",
            .no_origin => "missing Origin",
            .bad_origin => "bad Origin",
            .bad_token => "bad token",
            .ambiguous_header => "a header that must appear once appears twice",
            .bad_host => "host not allowed",
            .no_forwarded_for => "no X-Forwarded-For",
            .bad_forwarded_for => "X-Forwarded-For is not an address",
            .own_addresses_stale => "this node's own addresses could not be confirmed with Tailscale for too long",
            .no_token => "no token",
            .cross_site_token => "a token sent from another site",
        };
    }
};

pub const Decision = union(enum) {
    allow,
    deny: Refusal,
};

/// Decide in a fixed order, so a log line says the first reason a request failed: every other check
/// first (`decideAllButToken`), the token last (`checkToken`), so a request refused for another reason
/// never counts as a guess at the token.
pub fn decide(cfg: Config, request: Request) Decision {
    switch (decideAllButToken(cfg, request)) {
        .allow => {},
        .deny => |why| return .{ .deny = why },
    }
    return switch (checkToken(cfg, request)) {
        .none, .right => .allow,
        .missing => .{ .deny = .no_token },
        .wrong, .wrong_cookie => .{ .deny = .bad_token },
        .cross_site => .{ .deny = .cross_site_token },
    };
}

/// Every check but the token's, for the token form (a static page that carries nothing from the
/// bridge): only in token mode, so an owner or secret deployment never serves it without its checks.
pub fn decideLoginPage(cfg: Config, request: Request) Decision {
    if (cfg.token == null) return .{ .deny = .unconfigured };
    return decideAllButToken(cfg, request);
}

/// The token a request presents, from the header, the query or the cookie, in that order (the
/// order `checkToken` reads them in); null when it presents none.
pub fn presentedToken(request: Request) ?[]const u8 {
    if (request.header("rweb-token") orelse request.query_token) |t| return t;
    for (request.headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "cookie")) continue;
        if (cookieValue(h.value, "rweb-token")) |v| return v;
    }
    return null;
}

/// Most `rweb-token` cookie values compared in one request.
pub const max_cookie_token_checks: usize = 4;

/// What a request's token says, in token mode.
pub const TokenCheck = enum {
    /// No token is configured: there is nothing to check.
    none,
    right,
    /// No token at all: no header, query or cookie.
    missing,
    /// A wrong token in the header or the query: a guess, which the server counts.
    wrong,
    /// Only a cookie, and none of its checked `rweb-token` values is right. The server tracks wrong
    /// cookies on non-login paths under a separate budget so planted cookies on `/` do not lock the
    /// owner out while cookie guessing cannot run unthrottled.
    wrong_cookie,
    /// A token in the header or the query sent by a page of another origin: refused without being
    /// compared or counted (no page elsewhere has any business sending one).
    cross_site,
};

/// The token, in constant time: the header's or the query's when there is one (from this origin
/// only), else up to `max_cookie_token_checks` `rweb-token` cookies across all `Cookie` headers.
pub fn checkToken(cfg: Config, request: Request) TokenCheck {
    const want = cfg.token orelse return .none;
    if (request.header("rweb-token") orelse request.query_token) |got| {
        if (fromAnotherOrigin(cfg, request)) return .cross_site;
        return if (constantTimeEql(want, got)) .right else .wrong;
    }
    var any = false;
    var right = false;
    var checked: usize = 0;
    for (request.headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "cookie")) continue;
        var it = std.mem.tokenizeAny(u8, h.value, "; ");
        while (it.next()) |kv| {
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
            if (!std.mem.eql(u8, kv[0..eq], "rweb-token")) continue;
            any = true;
            if (checked >= max_cookie_token_checks) continue;
            checked += 1;
            // Up to `max_cookie_token_checks` values are compared so a planted cookie beside the
            // right one does not hide it while one request cannot pack hundreds of guesses.
            if (constantTimeEql(want, kv[eq + 1 ..])) right = true;
        }
    }
    if (right) return .right;
    return if (any) .wrong_cookie else .missing;
}

/// Whether a browser says the request comes from a page of another origin: an `Origin` that is not
/// this host's, or `Sec-Fetch-Site` other than `same-origin` (this page) or `none` (typed, a
/// bookmark). `same-site` is another origin too: another port on this host.
pub fn fromAnotherOrigin(cfg: Config, request: Request) bool {
    if (request.header("sec-fetch-site")) |site| {
        if (!std.ascii.eqlIgnoreCase(site, "same-origin") and !std.ascii.eqlIgnoreCase(site, "none")) return true;
    }
    if (request.header("origin")) |origin| {
        const host = requestHost(cfg, request) orelse return true;
        if (!originMatches(pageScheme(cfg), origin, host)) return true;
    }
    return false;
}

/// The scheme the bridge's pages reach the browser over, from the configuration and never from a
/// header: HTTPS behind Tailscale Serve (an owner rule; Serve has no plain-HTTP mode rweb uses), plain
/// HTTP for a token deployment (loopback, or an SSH tunnel to it).
pub const Scheme = enum {
    http,
    https,

    pub fn defaultPort(s: Scheme) u16 {
        return switch (s) {
            .http => 80,
            .https => 443,
        };
    }
};

pub fn pageScheme(cfg: Config) Scheme {
    return if (cfg.owner != null) .https else .http;
}

/// The authority (`host[:port]`) the browser asked for. Behind Serve (an owner rule) it is
/// `X-Forwarded-Host`, which Serve sets after removing any copy the client sent, or `Host` when
/// there is none. With no proxy in front it is `Host` only: an `X-Forwarded-Host` there could come
/// from anyone, a page reached through a rebound name included.
pub fn requestHost(cfg: Config, request: Request) ?[]const u8 {
    if (cfg.owner != null) return request.header("x-forwarded-host") orelse request.header("host");
    return request.header("host");
}

/// Every check but the token's.
pub fn decideAllButToken(cfg: Config, request: Request) Decision {
    if (cfg.owner == null and cfg.token == null) return .{ .deny = .unconfigured };

    if (cfg.allowed_peer_uids) |uids| {
        const uid = request.peer_uid orelse return .{ .deny = .wrong_peer };
        var ok = false;
        for (uids) |u| if (u == uid) {
            ok = true;
        };
        if (!ok) return .{ .deny = .wrong_peer };
    }

    if (duplicatedSecurityHeader(request.headers)) return .{ .deny = .ambiguous_header };

    // Funnel marks public-internet requests; refuse any header in its family.
    for (request.headers) |h| {
        if (std.ascii.startsWithIgnoreCase(h.name, "tailscale-funnel")) return .{ .deny = .funnel };
    }

    if (cfg.owner) |want_owner| {
        const login = request.header("tailscale-user-login") orelse return .{ .deny = .no_identity };
        if (!std.mem.eql(u8, login, want_owner)) return .{ .deny = .wrong_user };
    }

    if (!cfg.allow_own_address and cfg.own_addresses.len > 0) {
        // A list that may be out of date would silently miss a new address of this node: refuse.
        if (cfg.own_addresses_stale) return .{ .deny = .own_addresses_stale };
        const xff = request.header("x-forwarded-for") orelse return .{ .deny = .no_forwarded_for };
        var seen = false;
        var it = std.mem.tokenizeAny(u8, xff, ", ");
        while (it.next()) |addr| {
            seen = true;
            const a = parseAddress(addr) orelse return .{ .deny = .bad_forwarded_for };
            if (isLoopbackOrLinkLocal(a)) return .{ .deny = .own_address };
            for (cfg.own_addresses) |own| if (sameAddress(a, own)) return .{ .deny = .own_address };
        }
        if (!seen) return .{ .deny = .bad_forwarded_for };
    }

    const scheme = pageScheme(cfg);
    const host = requestHost(cfg, request);
    if (cfg.allowed_hosts.len > 0) {
        const h = host orelse return .{ .deny = .bad_host };
        if (!hostAllowed(cfg.allowed_hosts, h, scheme)) return .{ .deny = .bad_host };
    }

    if (request.is_websocket_upgrade or request.requires_origin) {
        const origin = request.header("origin") orelse return .{ .deny = .no_origin };
        if (!originMatches(scheme, origin, host orelse return .{ .deny = .bad_origin })) return .{ .deny = .bad_origin };
    }
    return .allow;
}

/// Loopback (`127.0.0.0/8`, `::1`) or link-local (`169.254.0.0/16`, `fe80::/10`): always local to
/// this host (or its direct link) and never a remote Tailscale peer.
pub fn isLoopbackOrLinkLocal(a: Ip) bool {
    return switch (a) {
        .v4 => |b| b[0] == 127 or (b[0] == 169 and b[1] == 254),
        .v6 => |b| blk: {
            if (std.mem.allEqual(u8, b[0..15], 0) and b[15] == 1) break :blk true;
            if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) break :blk true;
            break :blk false;
        },
    };
}

/// Headers whose single value the decision relies on. Two of them cannot both be the proxy's.
const single_headers = [_][]const u8{
    "host",
    "origin",
    "x-forwarded-host",
    "x-forwarded-for",
    "tailscale-user-login",
    "rweb-token",
    "x-forwarded-proto",
    "sec-fetch-site",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
};

fn duplicatedSecurityHeader(headers: []const Header) bool {
    for (single_headers) |name| {
        var n: u32 = 0;
        for (headers) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) {
            n += 1;
        };
        if (n > 1) return true;
    }
    return false;
}

/// A request's `host[:port]` against a list of allowed hosts, each a bare name (any port) or
/// `name:port` (that port only; `[v6]:port` for an IPv6 address). A host with no port is on the
/// scheme's default port.
pub fn hostAllowed(allowed: []const []const u8, host: []const u8, scheme: Scheme) bool {
    const got = authority(host, scheme) orelse return false;
    for (allowed) |a| {
        const want = splitHost(a) orelse continue;
        if (!std.ascii.eqlIgnoreCase(want.name, got.name)) continue;
        if (want.port) |p| if ((parsePort(p) orelse continue) != got.port) continue;
        return true;
    }
    return false;
}

/// A browser's `host[:port]` (a `Host`, or an origin's authority) as a name and the port it means:
/// the scheme's default when none is written. Null when it is not one: no name, a port that is not
/// 1 to 65535 in plain digits without a leading zero, or an IPv6 address without brackets.
const Authority = struct { name: []const u8, port: u16 };

fn authority(text: []const u8, scheme: Scheme) ?Authority {
    const s = splitHost(text) orelse return null;
    if (s.name.len == 0) return null;
    if (text[0] != '[' and std.mem.indexOfScalar(u8, s.name, ':') != null) return null;
    return .{ .name = s.name, .port = if (s.port) |p| parsePort(p) orelse return null else scheme.defaultPort() };
}

fn parsePort(p: []const u8) ?u16 {
    // As browsers write a port: digits only (parseInt would also take `+` and `_`), no leading zero.
    if (p.len == 0 or p.len > 5 or p[0] == '0') return null;
    for (p) |c| if (!std.ascii.isDigit(c)) return null;
    const n = std.fmt.parseInt(u16, p, 10) catch return null;
    return if (n == 0) null else n;
}

/// `name[:port]`, `[v6][:port]` or a bare IPv6 address, split; null when brackets do not close.
fn splitHost(h: []const u8) ?struct { name: []const u8, port: ?[]const u8 } {
    if (h.len > 0 and h[0] == '[') {
        const close = std.mem.indexOfScalar(u8, h, ']') orelse return null;
        const rest = h[close + 1 ..];
        if (rest.len == 0) return .{ .name = h[1..close], .port = null };
        if (rest[0] != ':') return null;
        return .{ .name = h[1..close], .port = rest[1..] };
    }
    if (std.mem.lastIndexOfScalar(u8, h, ':')) |c| {
        if (std.mem.indexOfScalar(u8, h[0..c], ':') == null) return .{ .name = h[0..c], .port = h[c + 1 ..] };
    }
    return .{ .name = h, .port = null }; // a name, or a bare IPv6 address
}

/// An IP address as bytes (`parseAddress`).
pub const Ip = union(enum) {
    v4: [4]u8,
    v6: [16]u8,

    pub fn format(ip: Ip, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (ip) {
            .v4 => |b| try w.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }),
            .v6 => |b| {
                // std writes `[addr]:port`; the address is what is wanted.
                var buf: [64]u8 = undefined;
                const text = std.fmt.bufPrint(&buf, "{f}", .{std.Io.net.Ip6Address{ .bytes = b, .port = 0 }}) catch unreachable; // 47 bytes at most
                try w.writeAll(text[1 .. std.mem.lastIndexOfScalar(u8, text, ']') orelse text.len]);
            },
        }
    }
};

/// Addresses known when the program is written (tests, fixed lists), parsed at compile time.
pub fn ips(comptime texts: []const []const u8) [texts.len]Ip {
    return comptime blk: {
        var out: [texts.len]Ip = undefined;
        for (texts, 0..) |t, i| out[i] = parseAddress(t) orelse @compileError("not an IP address: " ++ t);
        break :blk out;
    };
}

/// Whether `text` is an IP address this module can compare (IPv4, IPv6, IPv4-mapped, with or
/// without brackets or a zone).
pub fn isAddress(text: []const u8) bool {
    return parseAddress(text) != null;
}

/// An IP literal as bytes, with an IPv4-mapped IPv6 address turned into IPv4 and any zone dropped.
pub fn parseAddress(text: []const u8) ?Ip {
    const t = std.mem.trim(u8, text, "[]");
    if (std.Io.net.Ip4Address.parse(t, 0)) |a| return .{ .v4 = a.bytes } else |_| {}
    const no_zone = t[0 .. std.mem.indexOfScalar(u8, t, '%') orelse t.len];
    const a6 = std.Io.net.Ip6Address.parse(no_zone, 0) catch return null;
    const b = a6.bytes;
    if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) return .{ .v4 = b[12..16].* };
    return .{ .v6 = b };
}

pub fn sameAddress(a: Ip, b: Ip) bool {
    return switch (a) {
        .v4 => |x| b == .v4 and std.mem.eql(u8, &x, &b.v4),
        .v6 => |x| b == .v6 and std.mem.eql(u8, &x, &b.v6),
    };
}

/// An `Origin` against the authority the request asked for (`requestHost`): the same scheme (the
/// one the configuration serves pages over), host name (in any case) and port, where a missing port is
/// the scheme's default. `https://box` is `box:443`, so it is not `box:80`'s page, and `http://box` is
/// not `box`'s page behind Serve.
pub fn originMatches(scheme: Scheme, origin: []const u8, host: []const u8) bool {
    const prefix = switch (scheme) {
        .http => "http://",
        .https => "https://",
    };
    if (origin.len < prefix.len or !std.ascii.eqlIgnoreCase(origin[0..prefix.len], prefix)) return false;
    const rest = origin[prefix.len..];
    // Nothing but the authority: an origin has no path, query, fragment, user or spaces.
    if (std.mem.indexOfAny(u8, rest, "/?#@ \t") != null) return false;
    const o = authority(rest, scheme) orelse return false;
    const h = authority(host, scheme) orelse return false;
    return o.port == h.port and std.ascii.eqlIgnoreCase(o.name, h.name);
}

/// Whether two secrets are equal, taking the same time wherever they first differ (their lengths are
/// not secret). The one comparison of secrets in rweb: tokens, the transfer tokens and the backend
/// secret all use it. std's `crypto.timing_safe.eql` takes arrays of a length fixed at compile time.
pub fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

/// The value of cookie `name` in a `Cookie` header.
pub fn cookieValue(header: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.tokenizeAny(u8, header, "; ");
    while (it.next()) |kv| {
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
        if (std.mem.eql(u8, kv[0..eq], name)) return kv[eq + 1 ..];
    }
    return null;
}

/// Pull `token=` out of a request target's query string.
pub fn queryToken(target: []const u8) ?[]const u8 {
    const q = std.mem.indexOfScalar(u8, target, '?') orelse return null;
    var it = std.mem.tokenizeScalar(u8, target[q + 1 ..], '&');
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv, "token=")) return kv["token=".len..];
    }
    return null;
}

// ---- tests ----

const testing = std.testing;

const owner = "owner@example.com";
const base_cfg: Config = .{ .owner = owner, .own_addresses = &ips(&.{ "100.64.0.5", "fd7a:115c:a1e0::5" }) };

fn req(headers: []const Header) Request {
    return .{ .headers = headers };
}

fn expectDeny(want: Refusal, cfg: Config, r: Request) !void {
    try testing.expectEqual(Decision{ .deny = want }, decide(cfg, r));
}

test "the owner through Serve is allowed" {
    const h = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } };
    try testing.expectEqual(Decision.allow, decide(base_cfg, req(&h)));
}

test "refuses when nothing is configured" {
    try expectDeny(.unconfigured, .{}, req(&.{}));
}

test "refuses a wrong user, and a request with no identity" {
    const h = [_]Header{.{ .name = "Tailscale-User-Login", .value = "someone@example.com" }};
    try expectDeny(.wrong_user, base_cfg, req(&h));
    try expectDeny(.no_identity, base_cfg, req(&.{}));
    // Near misses are wrong users too.
    const h2 = [_]Header{.{ .name = "Tailscale-User-Login", .value = "OWNER@example.com" }};
    try expectDeny(.wrong_user, base_cfg, req(&h2));
}

test "refuses Funnel even with the owner's identity" {
    const h = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "Tailscale-Funnel-Request", .value = "?1" } };
    try expectDeny(.funnel, base_cfg, req(&h));
}

test "refuses the node's own address, unless the machine allows it" {
    const h = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.5" } };
    try expectDeny(.own_address, base_cfg, req(&h));
    const h6 = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "fd7a:115c:a1e0::5" } };
    try expectDeny(.own_address, base_cfg, req(&h6));
    // Forged lists still refuse when any entry is the node's own address.
    const hl = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9, 100.64.0.5" } };
    try expectDeny(.own_address, base_cfg, req(&hl));
    var allow = base_cfg;
    allow.allow_own_address = true;
    try testing.expectEqual(Decision.allow, decide(allow, req(&h)));
}

test "websocket upgrades need an Origin that matches the forwarded host" {
    const ok = [_]Header{
        .{ .name = "Tailscale-User-Login", .value = owner },
        .{ .name = "X-Forwarded-For", .value = "100.64.0.9" },
        .{ .name = "X-Forwarded-Host", .value = "box.tail1234.ts.net:10443" },
        .{ .name = "Origin", .value = "https://box.tail1234.ts.net:10443" },
    };
    var r = req(&ok);
    r.is_websocket_upgrade = true;
    try testing.expectEqual(Decision.allow, decide(base_cfg, r));

    const evil = [_]Header{
        .{ .name = "Tailscale-User-Login", .value = owner },
        .{ .name = "X-Forwarded-For", .value = "100.64.0.9" },
        .{ .name = "X-Forwarded-Host", .value = "box.tail1234.ts.net:10443" },
        .{ .name = "Origin", .value = "https://evil.example" },
    };
    r = req(&evil);
    r.is_websocket_upgrade = true;
    try expectDeny(.bad_origin, base_cfg, r);

    const none = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } };
    r = req(&none);
    r.is_websocket_upgrade = true;
    try expectDeny(.no_origin, base_cfg, r);

    // A plain page load needs no Origin.
    try testing.expectEqual(Decision.allow, decide(base_cfg, req(&none)));
}

test "an Origin must match on scheme, name and port" {
    const yes = struct {
        fn f(scheme: Scheme, origin: []const u8, host: []const u8) !void {
            try testing.expect(originMatches(scheme, origin, host));
        }
    }.f;
    const no = struct {
        fn f(scheme: Scheme, origin: []const u8, host: []const u8) !void {
            try testing.expect(!originMatches(scheme, origin, host));
        }
    }.f;
    // Serve's page, on 443 and on another HTTPS port; a default port written or not.
    try yes(.https, "https://box.tail1234.ts.net", "box.tail1234.ts.net");
    try yes(.https, "https://box.tail1234.ts.net:8443", "box.tail1234.ts.net:8443");
    try yes(.https, "https://box.tail1234.ts.net:443", "box.tail1234.ts.net");
    try yes(.https, "https://box.tail1234.ts.net", "box.tail1234.ts.net:443");
    try yes(.https, "HTTPS://BOX.tail1234.ts.net", "box.TAIL1234.ts.net");
    // The tunnel's page: IPv4, a name and IPv6 loopback.
    try yes(.http, "http://127.0.0.1:7690", "127.0.0.1:7690");
    try yes(.http, "http://localhost:7690", "localhost:7690");
    try yes(.http, "http://[::1]:7690", "[::1]:7690");
    try yes(.http, "http://localhost", "localhost:80");
    // Cross-scheme, both ways: a plain-HTTP page on port 80 of Serve's name, and an HTTPS page on
    // the tunnel's port.
    try no(.https, "http://box.tail1234.ts.net", "box.tail1234.ts.net");
    try no(.https, "http://box.tail1234.ts.net:443", "box.tail1234.ts.net");
    try no(.http, "https://127.0.0.1:7690", "127.0.0.1:7690");
    try no(.http, "https://localhost", "localhost");
    // Wrong ports, and a default port of the other scheme.
    try no(.https, "https://box.tail1234.ts.net", "box.tail1234.ts.net:8443");
    try no(.https, "https://box.tail1234.ts.net:8443", "box.tail1234.ts.net");
    try no(.https, "https://box.tail1234.ts.net:80", "box.tail1234.ts.net");
    try no(.http, "http://127.0.0.1:7691", "127.0.0.1:7690");
    try no(.http, "http://[::1]:7691", "[::1]:7690");
    try no(.http, "http://[::1]:7690", "127.0.0.1:7690");
    // Other names.
    try no(.https, "https://box.tail1234.ts.net.evil.com", "box.tail1234.ts.net");
    try no(.https, "https://evil.example", "box.tail1234.ts.net");
    // Malformed origins and hosts.
    for ([_][]const u8{
        "",                  "null",               "https://",
        "https://:443",      "https://box:",       "https://box:abc",
        "https://box:+443",  "https://box:4_43",   "https://box:0",
        "https://box:65536", "https://box:000443", "https://box:0443",
        "https://box/",      "https://box/x",      "https://box?x",
        "https://box#x",     "https://user@box",   "https://box ",
        "https://box\t",     "ftp://box",          "https:/box",
        "https//box",        "https://[::1",       "https://[::1]x",
        "https://::1",
    }) |bad| try no(.https, bad, "box");
    try no(.http, "http://::1", "::1");
    try no(.https, "https://box", "");
    try no(.https, "https://box", "box:");
    try no(.https, "https://box", "box:99999");
}

test "the scheme and the forwarded host come from the configuration, not from headers" {
    try testing.expectEqual(Scheme.https, pageScheme(base_cfg));
    try testing.expectEqual(Scheme.http, pageScheme(.{ .token = "t" }));
    try testing.expectEqual(Scheme.https, pageScheme(.{ .owner = owner, .token = "t" }));
    const fwd = [_]Header{ .{ .name = "Host", .value = "127.0.0.1:7690" }, .{ .name = "X-Forwarded-Host", .value = "evil.example" } };
    // Behind Serve the forwarded host is the one asked for; with no proxy, only Host is.
    try testing.expectEqualStrings("evil.example", requestHost(base_cfg, req(&fwd)).?);
    try testing.expectEqualStrings("127.0.0.1:7690", requestHost(.{ .token = "t" }, req(&fwd)).?);
}

test "unix peers: only the allowed uids" {
    var cfg = base_cfg;
    const uids = [_]u32{0};
    cfg.allowed_peer_uids = &uids;
    const h = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } };
    var r = req(&h);
    r.peer_uid = 0;
    try testing.expectEqual(Decision.allow, decide(cfg, r));
    r.peer_uid = 1000;
    try expectDeny(.wrong_peer, cfg, r);
    r.peer_uid = null; // could not be read: refuse
    try expectDeny(.wrong_peer, cfg, r);
}

test "token mode (local test servers)" {
    const cfg: Config = .{ .token = "s3cret-token" };
    try expectDeny(.no_token, cfg, req(&.{}));
    var r = req(&.{});
    r.query_token = "wrong";
    try expectDeny(.bad_token, cfg, r);
    r.query_token = "s3cret-token";
    try testing.expectEqual(Decision.allow, decide(cfg, r));
    const h = [_]Header{.{ .name = "rweb-token", .value = "s3cret-token" }};
    try testing.expectEqual(Decision.allow, decide(cfg, req(&h)));
    // Owner and token together: both are required.
    const both: Config = .{ .owner = owner, .token = "t" };
    const only_token = [_]Header{.{ .name = "rweb-token", .value = "t" }};
    try expectDeny(.no_identity, both, req(&only_token));
}

test "queryToken" {
    try testing.expectEqualStrings("abc", queryToken("/ws?token=abc").?);
    try testing.expectEqualStrings("abc", queryToken("/?x=1&token=abc&y=2").?);
    try testing.expect(queryToken("/ws") == null);
    try testing.expect(queryToken("/ws?tokenx=1") == null);
}

test "token from a cookie (subresources and the socket carry it, not the query)" {
    const cfg: Config = .{ .token = "tok123" };
    const good = [_]Header{.{ .name = "Cookie", .value = "a=b; rweb-token=tok123; c=d" }};
    try testing.expectEqual(Decision.allow, decide(cfg, req(&good)));
    const bad = [_]Header{.{ .name = "Cookie", .value = "rweb-token=nope" }};
    try expectDeny(.bad_token, cfg, req(&bad));
    const other = [_]Header{.{ .name = "Cookie", .value = "xrweb-token=tok123" }};
    try expectDeny(.no_token, cfg, req(&other));
    try testing.expectEqualStrings("1", cookieValue("x=1; y=2; z=3", "x").?);
    try testing.expect(cookieValue("", "x") == null);
}

test "a token is compared only after every other check, and only from this origin" {
    const cfg: Config = .{ .token = "tok123", .allowed_hosts = &.{"127.0.0.1:7700"} };
    const host = Header{ .name = "Host", .value = "127.0.0.1:7700" };
    // A foreign Host is refused for that, never as a token: the server counts only `wrong`.
    try expectDeny(.bad_host, cfg, .{ .headers = &.{.{ .name = "Host", .value = "evil.example" }}, .query_token = "nope" });
    try testing.expectEqual(Decision.allow, decide(cfg, .{ .headers = &.{host}, .query_token = "tok123" }));
    try testing.expectEqual(TokenCheck.wrong, checkToken(cfg, .{ .headers = &.{host}, .query_token = "nope" }));
    try testing.expectEqual(TokenCheck.wrong, checkToken(cfg, .{ .headers = &.{ host, .{ .name = "rweb-token", .value = "nope" } } }));
    try testing.expectEqual(TokenCheck.none, checkToken(.{ .owner = owner }, .{ .headers = &.{host}, .query_token = "x" }));
    // From another origin, by Origin or by Sec-Fetch-Site (same-site: another port on this host), a
    // token in the header or the query is refused uncompared: the right one too.
    for ([_]Header{
        .{ .name = "Origin", .value = "http://127.0.0.1:9999" },
        .{ .name = "Origin", .value = "https://evil.example" },
        .{ .name = "Origin", .value = "null" },
        .{ .name = "Sec-Fetch-Site", .value = "cross-site" },
        .{ .name = "Sec-Fetch-Site", .value = "same-site" },
    }) |h| {
        for ([_][]const u8{ "nope", "tok123" }) |t| {
            try testing.expectEqual(TokenCheck.cross_site, checkToken(cfg, .{ .headers = &.{ host, h }, .query_token = t }));
            try testing.expectEqual(TokenCheck.cross_site, checkToken(cfg, .{ .headers = &.{ host, h, .{ .name = "rweb-token", .value = t } } }));
        }
        try expectDeny(.cross_site_token, cfg, .{ .headers = &.{ host, h }, .query_token = "tok123" });
    }
    // This origin, typed or followed from a bookmark.
    for ([_]Header{
        .{ .name = "Origin", .value = "http://127.0.0.1:7700" },
        .{ .name = "Sec-Fetch-Site", .value = "same-origin" },
        .{ .name = "Sec-Fetch-Site", .value = "none" },
    }) |h| try testing.expectEqual(TokenCheck.right, checkToken(cfg, .{ .headers = &.{ host, h }, .query_token = "tok123" }));
    // Cookies: a wrong one is never a guess, and a planted one does not hide the right one.
    try testing.expectEqual(TokenCheck.wrong_cookie, checkToken(cfg, .{ .headers = &.{ host, .{ .name = "Cookie", .value = "rweb-token=nope" } } }));
    try testing.expectEqual(TokenCheck.right, checkToken(cfg, .{ .headers = &.{ host, .{ .name = "Cookie", .value = "rweb-token=nope; rweb-token=tok123" } } }));
    try testing.expectEqual(TokenCheck.missing, checkToken(cfg, .{ .headers = &.{ host, .{ .name = "Cookie", .value = "x=1" } } }));
    // A doubled Sec-Fetch-Site is ambiguous.
    try expectDeny(.ambiguous_header, cfg, .{ .headers = &.{ host, .{ .name = "Sec-Fetch-Site", .value = "none" }, .{ .name = "sec-fetch-site", .value = "cross-site" } } });
}

test "an allowed host with a port allows that port only" {
    const loop = [_][]const u8{ "127.0.0.1:7700", "localhost:7700", "[::1]:7700" };
    for ([_][]const u8{ "127.0.0.1:7700", "LOCALHOST:7700", "[::1]:7700" }) |h| try testing.expect(hostAllowed(&loop, h, .http));
    for ([_][]const u8{ "127.0.0.1:7701", "127.0.0.1", "localhost", "[::1]", "evil.example:7700", "[::1", "[::1]x" }) |h| try testing.expect(!hostAllowed(&loop, h, .http));
    // Without a port, any port (an SSH tunnel's local port is not known to rweb).
    const any = [_][]const u8{ "127.0.0.1", "localhost", "[::1]" };
    for ([_][]const u8{ "127.0.0.1:7700", "localhost:1234", "[::1]:7700", "[::1]", "localhost" }) |h| try testing.expect(hostAllowed(&any, h, .http));
    try testing.expect(!hostAllowed(&any, "evil.example", .http));
    try testing.expect(hostAllowed(&.{"localhost:80"}, "localhost", .http));
}

test "the own-address rule compares addresses, and fails closed" {
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    // An IPv4-mapped IPv6 spelling, a differently written IPv6 spelling, bracketed, zoned.
    const mapped = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = "::ffff:100.64.0.5" } };
    try expectDeny(.own_address, base_cfg, req(&mapped));
    const long6 = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = "FD7A:115C:A1E0:0:0:0:0:5" } };
    try expectDeny(.own_address, base_cfg, req(&long6));
    const zoned = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = "[fd7a:115c:a1e0::5%1]" } };
    try expectDeny(.own_address, base_cfg, req(&zoned));
    // No X-Forwarded-For at all, an empty one, and one that is not an address.
    try expectDeny(.no_forwarded_for, base_cfg, req(&.{login}));
    const empty = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = " , " } };
    try expectDeny(.bad_forwarded_for, base_cfg, req(&empty));
    const junk = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = "100.64.0.9, not-an-ip" } };
    try expectDeny(.bad_forwarded_for, base_cfg, req(&junk));
    // A near miss is somebody else.
    const near = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = "100.64.0.50" } };
    try testing.expectEqual(Decision.allow, decide(base_cfg, req(&near)));
}

test "own addresses are parsed where they enter, and print as addresses" {
    try testing.expect(isAddress("100.64.0.5") and isAddress("[fd7a:115c:a1e0::5%1]") and isAddress("::ffff:100.64.0.5"));
    try testing.expect(!isAddress("") and !isAddress("100.64.0") and !isAddress("host.example") and !isAddress("100.64.0.5/32"));
    // An IPv4-mapped address is the IPv4 one.
    try testing.expect(sameAddress(parseAddress("::ffff:100.64.0.5").?, ips(&.{"100.64.0.5"})[0]));
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("100.64.0.5", try std.fmt.bufPrint(&buf, "{f}", .{ips(&.{"100.64.0.5"})[0]}));
    try testing.expectEqualStrings("fd7a:115c:a1e0::5", try std.fmt.bufPrint(&buf, "{f}", .{ips(&.{"fd7a:115c:a1e0::5"})[0]}));
}

test "a security header that appears twice is refused, in any case" {
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    const xff = Header{ .name = "X-Forwarded-For", .value = "100.64.0.9" };
    const twice = [_]Header{ login, .{ .name = "tailscale-user-login", .value = owner }, xff };
    try expectDeny(.ambiguous_header, base_cfg, req(&twice));
    const two_xff = [_]Header{ login, xff, .{ .name = "x-forwarded-for", .value = "100.64.0.5" } };
    try expectDeny(.ambiguous_header, base_cfg, req(&two_xff));
    const two_host = [_]Header{ login, xff, .{ .name = "Host", .value = "a" }, .{ .name = "HOST", .value = "b" } };
    try expectDeny(.ambiguous_header, base_cfg, req(&two_host));
}

test "every Funnel header refuses, not only one spelling" {
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    const h = [_]Header{ login, .{ .name = "tailscale-funnel-something-new", .value = "1" } };
    try expectDeny(.funnel, base_cfg, req(&h));
}

test "a host list refuses any other Host, on every request" {
    var cfg = base_cfg;
    cfg.allowed_hosts = &.{"box.tail1234.ts.net"};
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    const xff = Header{ .name = "X-Forwarded-For", .value = "100.64.0.9" };
    const ok = [_]Header{ login, xff, .{ .name = "X-Forwarded-Host", .value = "BOX.tail1234.ts.net:10443" } };
    try testing.expectEqual(Decision.allow, decide(cfg, req(&ok)));
    const rebound = [_]Header{ login, xff, .{ .name = "Host", .value = "evil.example" } };
    try expectDeny(.bad_host, cfg, req(&rebound));
    const none = [_]Header{ login, xff };
    try expectDeny(.bad_host, cfg, req(&none));
    // The forwarded host wins over Host, so a proxy-supplied name cannot be bypassed by Host.
    const mixed = [_]Header{ login, xff, .{ .name = "Host", .value = "box.tail1234.ts.net" }, .{ .name = "X-Forwarded-Host", .value = "evil.example" } };
    try expectDeny(.bad_host, cfg, req(&mixed));
    try testing.expect(hostAllowed(&.{"a.example"}, "a.example", .https));
    try testing.expect(hostAllowed(&.{"::1"}, "[::1]:8080", .http));
    try testing.expect(!hostAllowed(&.{"a.example"}, "a.example.evil.com", .https));
    try testing.expect(!hostAllowed(&.{"a.example"}, "", .https));
}

test "a PUT needs the page's own Origin, as a WebSocket does" {
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    const xff = Header{ .name = "X-Forwarded-For", .value = "100.64.0.9" };
    const host = Header{ .name = "X-Forwarded-Host", .value = "box.tail1234.ts.net" };
    const ok = [_]Header{ login, xff, host, .{ .name = "Origin", .value = "https://box.tail1234.ts.net" } };
    var r = req(&ok);
    r.requires_origin = true;
    try testing.expectEqual(Decision.allow, decide(base_cfg, r));
    const evil = [_]Header{ login, xff, host, .{ .name = "Origin", .value = "https://evil.example" } };
    r = req(&evil);
    r.requires_origin = true;
    try expectDeny(.bad_origin, base_cfg, r);
    const none = [_]Header{ login, xff, host };
    r = req(&none);
    r.requires_origin = true;
    try expectDeny(.no_origin, base_cfg, r);
}

test "the token form is judged on every check but the token, and only in token mode" {
    const cfg: Config = .{ .token = "s3cret-token", .allowed_hosts = &.{"127.0.0.1"} };
    const ok_host = [_]Header{.{ .name = "Host", .value = "127.0.0.1:7700" }};
    try expectDeny(.no_token, cfg, req(&ok_host));
    try testing.expectEqual(Decision.allow, decideLoginPage(cfg, req(&ok_host)));
    // The other checks still apply: a rebound host name gets no form.
    const evil = [_]Header{.{ .name = "Host", .value = "evil.example" }};
    try expectDeny(.bad_host, .{ .token = "t", .allowed_hosts = &.{"127.0.0.1"} }, .{ .headers = &evil, .query_token = "t" });
    try testing.expectEqual(Decision{ .deny = .bad_host }, decideLoginPage(cfg, req(&evil)));
    // Owner and secret deployments (no token) never get it.
    const login = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } };
    try testing.expectEqual(Decision{ .deny = .unconfigured }, decideLoginPage(base_cfg, req(&login)));
    // Owner and token together: the owner rule still stands in front of the form.
    const both: Config = .{ .owner = owner, .token = "t" };
    try testing.expectEqual(Decision{ .deny = .no_identity }, decideLoginPage(both, req(&.{})));
    try testing.expectEqual(Decision.allow, decideLoginPage(both, req(&.{ login[0], .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } })));
    // What counts as presenting a token: header, query or cookie.
    try testing.expect(presentedToken(req(&.{})) == null);
    try testing.expectEqualStrings("h", presentedToken(.{ .headers = &.{.{ .name = "RWEB-TOKEN", .value = "h" }}, .query_token = "q" }).?);
    try testing.expectEqualStrings("q", presentedToken(.{ .headers = &.{}, .query_token = "q" }).?);
    try testing.expectEqualStrings("c", presentedToken(req(&.{.{ .name = "Cookie", .value = "rweb-token=c" }})).?);
}

test "own addresses that could not be confirmed refuse every request the rule would judge" {
    var h = [_]Header{ .{ .name = "Tailscale-User-Login", .value = owner }, .{ .name = "X-Forwarded-For", .value = "100.64.0.9" } };
    try testing.expectEqual(Decision.allow, decide(base_cfg, req(&h)));
    var stale = base_cfg;
    stale.own_addresses_stale = true;
    try expectDeny(.own_addresses_stale, stale, req(&h));
    // Not when the owner has said requests from this node are fine: the list is not used then.
    stale.allow_own_address = true;
    try testing.expectEqual(Decision.allow, decide(stale, req(&h)));
}

test "round 7: a page of another scheme or port is refused on every path that checks Origin" {
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    const xff = Header{ .name = "X-Forwarded-For", .value = "100.64.0.9" };
    const fwd = Header{ .name = "X-Forwarded-Host", .value = "box.tail1234.ts.net" };
    // Behind Serve: the HTTPS page passes; a plain-HTTP page on port 80 of the same name, or an HTTPS
    // page on another port, opens no socket and makes no PUT.
    for ([_]bool{ true, false }) |upgrade| {
        const good = [_]Header{ login, xff, fwd, .{ .name = "Origin", .value = "https://box.tail1234.ts.net" } };
        var r = req(&good);
        r.is_websocket_upgrade = upgrade;
        r.requires_origin = !upgrade;
        try testing.expectEqual(Decision.allow, decide(base_cfg, r));
        for ([_][]const u8{ "http://box.tail1234.ts.net", "https://box.tail1234.ts.net:8443", "http://box.tail1234.ts.net:443" }) |o| {
            const bad = [_]Header{ login, xff, fwd, .{ .name = "Origin", .value = o } };
            r = req(&bad);
            r.is_websocket_upgrade = upgrade;
            r.requires_origin = !upgrade;
            try expectDeny(.bad_origin, base_cfg, r);
        }
    }
    // Token mode (no proxy): the tunnel's HTTP page passes, an HTTPS page on the same port does not,
    // over IPv4 and IPv6 loopback.
    const cfg: Config = .{ .token = "tok123", .allowed_hosts = &.{ "127.0.0.1:7700", "[::1]:7700" } };
    for ([_][2][]const u8{ .{ "127.0.0.1:7700", "http://127.0.0.1:7700" }, .{ "[::1]:7700", "http://[::1]:7700" } }) |hp| {
        const good = [_]Header{ .{ .name = "Host", .value = hp[0] }, .{ .name = "Origin", .value = hp[1] }, .{ .name = "rweb-token", .value = "tok123" } };
        var r = req(&good);
        r.is_websocket_upgrade = true;
        try testing.expectEqual(Decision.allow, decide(cfg, r));
        r.is_websocket_upgrade = false;
        r.requires_origin = true;
        try testing.expectEqual(Decision.allow, decide(cfg, r));
        var https_origin: [64]u8 = undefined;
        const ho = try std.fmt.bufPrint(&https_origin, "https://{s}", .{hp[0]});
        const bad = [_]Header{ .{ .name = "Host", .value = hp[0] }, .{ .name = "Origin", .value = ho }, .{ .name = "rweb-token", .value = "tok123" } };
        r = req(&bad);
        r.requires_origin = true;
        try expectDeny(.bad_origin, cfg, r);
        // The token sign-in guard: a header or query token from that page is refused, uncompared.
        try testing.expectEqual(TokenCheck.cross_site, checkToken(cfg, req(&bad)));
        try testing.expectEqual(TokenCheck.cross_site, checkToken(cfg, .{ .headers = bad[0..2], .query_token = "tok123" }));
    }
    // Command-line sign-in is unchanged: the printed address typed or opened, with no Origin.
    const typed = [_]Header{ .{ .name = "Host", .value = "127.0.0.1:7700" }, .{ .name = "Sec-Fetch-Site", .value = "none" } };
    try testing.expectEqual(Decision.allow, decide(cfg, .{ .headers = &typed, .query_token = "tok123" }));
    // An X-Forwarded-Host with no proxy in front is not read: it neither lets a rebound name in nor
    // makes the tunnel's own page look foreign.
    const rebound = [_]Header{ .{ .name = "Host", .value = "evil.example:7700" }, .{ .name = "X-Forwarded-Host", .value = "127.0.0.1:7700" } };
    try expectDeny(.bad_host, cfg, .{ .headers = &rebound, .query_token = "tok123" });
    try testing.expectEqual(Decision{ .deny = .bad_host }, decideLoginPage(cfg, req(&rebound)));
    const odd = [_]Header{ .{ .name = "Host", .value = "127.0.0.1:7700" }, .{ .name = "X-Forwarded-Host", .value = "evil.example" }, .{ .name = "Origin", .value = "http://127.0.0.1:7700" } };
    var r = req(&odd);
    r.is_websocket_upgrade = true;
    r.query_token = "tok123";
    try testing.expectEqual(Decision.allow, decide(cfg, r));
    // A host with a default port written out is the same host.
    try testing.expect(hostAllowed(&.{"box:443"}, "box", .https));
    try testing.expect(!hostAllowed(&.{"box:443"}, "box", .http));
    try testing.expect(hostAllowed(&.{"localhost:80"}, "localhost", .http));
    try testing.expect(!hostAllowed(&.{"box:443"}, "box:4430", .https));
    try testing.expect(!hostAllowed(&.{"box"}, "box:x", .https));
}

test "round 8: multiple Cookie headers, cookie check cap, loopback/link-local XFF, duplicate WS headers" {
    const cfg: Config = .{ .token = "tok123" };
    // Token in a second Cookie header is still found.
    const two_hdrs = [_]Header{
        .{ .name = "Cookie", .value = "a=1; rweb-token=wrong1" },
        .{ .name = "Cookie", .value = "rweb-token=tok123" },
    };
    try testing.expectEqual(TokenCheck.right, checkToken(cfg, req(&two_hdrs)));
    try testing.expectEqualStrings("wrong1", presentedToken(req(&two_hdrs)).?);
    const second_only = [_]Header{
        .{ .name = "Cookie", .value = "a=1" },
        .{ .name = "Cookie", .value = "rweb-token=tok123" },
    };
    try testing.expectEqualStrings("tok123", presentedToken(req(&second_only)).?);

    // At most max_cookie_token_checks (4) rweb-token cookie values are compared per request.
    const within = [_]Header{.{ .name = "Cookie", .value = "rweb-token=1; rweb-token=2; rweb-token=3; rweb-token=tok123" }};
    try testing.expectEqual(TokenCheck.right, checkToken(cfg, req(&within)));
    const past_cap = [_]Header{.{ .name = "Cookie", .value = "rweb-token=1; rweb-token=2; rweb-token=3; rweb-token=4; rweb-token=tok123" }};
    try testing.expectEqual(TokenCheck.wrong_cookie, checkToken(cfg, req(&past_cap)));

    // Loopback and link-local XFF addresses are refused as own_address when own-address protection is on.
    const login = Header{ .name = "Tailscale-User-Login", .value = owner };
    for ([_][]const u8{ "127.0.0.1", "127.0.0.2", "::ffff:127.0.0.1", "::1", "169.254.1.2", "fe80::1", "100.64.0.9, 127.0.0.1" }) |addr| {
        const h = [_]Header{ login, .{ .name = "X-Forwarded-For", .value = addr } };
        try expectDeny(.own_address, base_cfg, req(&h));
    }

    // Duplicated WebSocket upgrade headers are refused as ambiguous.
    const xff = Header{ .name = "X-Forwarded-For", .value = "100.64.0.9" };
    for ([_][2]Header{
        .{ .{ .name = "Upgrade", .value = "websocket" }, .{ .name = "upgrade", .value = "h2c" } },
        .{ .{ .name = "Sec-WebSocket-Key", .value = "a" }, .{ .name = "sec-websocket-key", .value = "b" } },
        .{ .{ .name = "Sec-WebSocket-Version", .value = "13" }, .{ .name = "sec-websocket-version", .value = "8" } },
    }) |pair| {
        const h = [_]Header{ login, xff, pair[0], pair[1] };
        try expectDeny(.ambiguous_header, base_cfg, req(&h));
    }
}
