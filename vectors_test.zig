//! Every vector of vectors/*.json (the reference implementation's, see SPEC_SOURCE).
//! It sits at the package root so that @embedFile reaches vectors/.

const std = @import("std");
const lease = @import("src/lease.zig");
const testing = std.testing;
const Value = std.json.Value;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;

const files = .{
    .keys = @embedFile("vectors/keys.json"),
    .lease = @embedFile("vectors/lease.json"),
    .check = @embedFile("vectors/check.json"),
    .wrap = @embedFile("vectors/wrap.json"),
    .pop = @embedFile("vectors/pop.json"),
    .offline = @embedFile("vectors/offline.json"),
    .key = @embedFile("vectors/key.json"),
    .mldsa65 = @embedFile("vectors/mldsa65.json"),
};

fn load(comptime text: []const u8) !std.json.Parsed(Value) {
    return std.json.parseFromSlice(Value, testing.allocator, text, .{});
}

fn get(v: Value, k: []const u8) Value {
    return v.object.get(k) orelse std.debug.panic("no field {s}", .{k});
}
fn str(v: Value, k: []const u8) []const u8 {
    return get(v, k).string;
}
fn int(v: Value, k: []const u8) u64 {
    return @intCast(get(v, k).integer);
}

/// Hex into a fresh buffer; free with testing.allocator.
fn hex(s: []const u8) ![]u8 {
    const out = try testing.allocator.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}
fn arr(comptime N: usize, s: []const u8) [N]u8 {
    var out: [N]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

const Fixture = struct {
    dev: lease.Device,
    other: lease.Device,
    keys: [2]lease.TrustedKey,
};

fn fixture(k: Value) !Fixture {
    return .{
        .dev = try lease.Device.fromSeed(arr(32, str(get(k, "device"), "seed"))),
        .other = try lease.Device.fromSeed(arr(32, str(get(k, "device_other"), "seed"))),
        .keys = .{
            .{ .kid = 1, .ed25519 = arr(32, str(get(k, "signer"), "ed25519_pub")), .mldsa65 = arr(1952, str(get(k, "signer"), "mldsa65_pub")) },
            .{ .kid = 2, .ed25519 = arr(32, str(get(k, "signer_other"), "ed25519_pub")), .mldsa65 = arr(1952, str(get(k, "signer_other"), "mldsa65_pub")) },
        },
    };
}

test "device keys" {
    const k = try load(files.keys);
    defer k.deinit();
    const f = try fixture(k.value);
    for ([_][]const u8{ "device", "device_other" }, [_]*const lease.Device{ &f.dev, &f.other }) |name, d| {
        const j = get(k.value, name);
        try testing.expectEqualSlices(u8, &arr(1216, str(j, "pub")), &d.public);
        try testing.expectEqualSlices(u8, &arr(16, str(j, "device_id")), &d.id);
    }
}

test "check vectors" {
    const k = try load(files.keys);
    defer k.deinit();
    const f = try fixture(k.value);
    const c = try load(files.check);
    defer c.deinit();
    const cases = c.value.array.items;
    try testing.expect(cases.len >= 40);
    for (cases) |cv| {
        const wire = try hex(str(cv, "wire"));
        defer testing.allocator.free(wire);
        var keys: [2]lease.TrustedKey = undefined;
        var nk: usize = 0;
        for (get(cv, "kids").array.items) |kid| {
            keys[nk] = f.keys[@as(usize, @intCast(kid.integer)) - 1];
            nk += 1;
        }
        const dev = if (std.mem.eql(u8, str(cv, "device"), "main")) &f.dev else &f.other;
        const input = lease.CheckInput{
            .wire = wire,
            .now = int(cv, "now"),
            .last_seen = int(cv, "last_seen"),
            .device_pub = &dev.public,
            .product = str(cv, "product"),
            .keys = keys[0..nk],
        };
        const r = if (get(cv, "install").bool) lease.install(input) else lease.check(input);
        const e = get(cv, "expect");
        const name = str(cv, "name");
        errdefer std.debug.print("case {s}: {t} {?t}\n", .{ name, r.status, r.reason });
        try testing.expectEqualStrings(str(e, "status"), @tagName(r.status));
        switch (get(e, "reason")) {
            .null => try testing.expect(r.reason == null),
            .string => |s| try testing.expectEqualStrings(s, @tagName(r.reason.?)),
            else => unreachable,
        }
        try testing.expectEqual(int(e, "last_seen"), r.last_seen);
    }
}

test "lease fields and module keys" {
    const k = try load(files.keys);
    defer k.deinit();
    const f = try fixture(k.value);
    const l = try load(files.lease);
    defer l.deinit();
    const w = try load(files.wrap);
    defer w.deinit();
    const wire = try hex(str(l.value, "wire"));
    defer testing.allocator.free(wire);
    const fields = get(l.value, "fields");
    const r = lease.install(.{ .wire = wire, .now = int(fields, "issued_at") + 60, .last_seen = 0, .device_pub = &f.dev.public, .product = str(fields, "product"), .keys = f.keys[0..1] });
    try testing.expectEqual(lease.Status.ok, r.status);
    const ls = r.lease.?;
    try testing.expectEqualSlices(u8, &arr(16, str(fields, "license_id")), &ls.license_id);
    try testing.expect(ls.hasFeature(10) and !ls.hasFeature(3));
    try testing.expectEqual(@as(usize, 2), ls.modules().len);
    const key = f.dev.unwrapModuleKey(&ls.license_id, ls.module(7).?).?;
    try testing.expectEqualSlices(u8, &arr(32, str(w.value, "module_key")), &key);

    for (get(w.value, "unwrap").array.items) |c| {
        const dev = if (std.mem.eql(u8, str(c, "secret"), "main")) &f.dev else &f.other;
        const enc = arr(1120, str(c, "enc"));
        const wrapped = arr(48, str(c, "wrapped"));
        const m = lease.Module{ .module_id = @intCast(int(c, "module_id")), .enc = &enc, .wrapped = &wrapped };
        const got = dev.unwrapModuleKey(&arr(16, str(c, "license_id")), m);
        if (std.mem.eql(u8, str(c, "expect"), "tag")) {
            try testing.expect(got == null);
        } else {
            try testing.expectEqualSlices(u8, &arr(32, str(c, "expect")), &got.?);
        }
    }
}

test "pop vectors" {
    const k = try load(files.keys);
    defer k.deinit();
    const f = try fixture(k.value);
    const p = try load(files.pop);
    defer p.deinit();
    const enc = try hex(str(p.value, "enc"));
    defer testing.allocator.free(enc);
    const token = try hex(str(p.value, "token"));
    defer testing.allocator.free(token);
    try testing.expectEqualSlices(u8, &arr(32, str(p.value, "proof")), &f.dev.prove(enc, token).?);
    try testing.expectEqualSlices(u8, &arr(32, str(p.value, "proof_other_device")), &f.other.prove(enc, token).?);
    try testing.expect(f.dev.prove(enc[1..], token) == null);
}

test "offline vectors" {
    const k = try load(files.keys);
    defer k.deinit();
    const f = try fixture(k.value);
    const o = try load(files.offline);
    defer o.deinit();
    const l = try load(files.lease);
    defer l.deinit();
    const wire = try hex(str(l.value, "wire"));
    defer testing.allocator.free(wire);
    for (get(o.value, "cases").array.items) |c| {
        const dev = if (std.mem.eql(u8, str(c, "secret"), "main")) &f.dev else &f.other;
        const reply = try hex(str(c, "reply"));
        defer testing.allocator.free(reply);
        const out = try testing.allocator.alloc(u8, lease.Device.replyLeaseLen(reply.len));
        defer testing.allocator.free(out);
        const got: []const u8 = if (dev.openReply(&arr(16, str(c, "license_id")), reply, out)) |m|
            (if (std.mem.eql(u8, m, wire)) "ok" else "other")
        else |e| switch (e) {
            error.Short => "short",
            error.Magic => "magic",
            error.Version => "version",
            error.Tag => "tag",
        };
        errdefer std.debug.print("case {s}\n", .{str(c, "name")});
        try testing.expectEqualStrings(str(c, "expect"), got);
    }
}

test "key vectors" {
    const k = try load(files.key);
    defer k.deinit();
    const prefix = str(k.value, "prefix");
    for (get(k.value, "parse").array.items) |p| {
        const e = get(p, "expect");
        if (lease.parseKey(str(p, "typed"), prefix)) |got| {
            try testing.expect(get(e, "ok").bool);
            try testing.expectEqualStrings(str(e, "key"), got.key());
            try testing.expectEqualStrings(str(e, "data"), &got.data);
        } else |err| {
            try testing.expect(!get(e, "ok").bool);
            const code: []const u8 = switch (err) {
                error.Length => "length",
                error.Symbol => "symbol",
                error.Check => "check",
            };
            try testing.expectEqualStrings(str(e, "error"), code);
        }
    }
    try testing.expectEqualSlices(u8, &arr(32, str(k.value, "key_hash")), &lease.keyHash(str(k.value, "data")[0..20]));
}

test "ml-dsa-65 differential" {
    const m = try load(files.mldsa65);
    defer m.deinit();
    const signer = try MLDSA65.PublicKey.fromBytes(arr(1952, str(m.value, "pub")));
    const other = try MLDSA65.PublicKey.fromBytes(arr(1952, str(m.value, "other_pub")));
    for (get(m.value, "cases").array.items) |c| {
        const msg = try hex(str(c, "msg"));
        defer testing.allocator.free(msg);
        const pk = if (std.mem.eql(u8, str(c, "pk"), "signer")) signer else other;
        const valid = if (MLDSA65.Signature.fromBytes(arr(3309, str(c, "sig")))) |sig|
            (if (sig.verify(msg, pk)) |_| true else |_| false)
        else |_|
            false;
        errdefer std.debug.print("case {s}\n", .{str(c, "name")});
        try testing.expectEqual(get(c, "valid").bool, valid);
    }
}
