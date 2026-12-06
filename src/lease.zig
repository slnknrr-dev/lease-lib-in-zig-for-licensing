//! Licenses leased to a device: the client side of lease v1.
//!
//! A program runs in full mode while it holds a lease signed by the server
//! (Ed25519 and ML-DSA-65), with a term and a grace period, bound to an
//! X-Wing device key that never leaves the machine. The format is
//! LEASE_SPEC.md of the reference implementation (lease-lib in TypeScript);
//! `vectors/` is a copy of its test vectors at the commit in `SPEC_SOURCE`.
//!
//! Only `std`, no allocator: a decoded lease borrows the bytes it was read from.

const std = @import("std");
const crypto = std.crypto;
const Ed25519 = crypto.sign.Ed25519;
const MLDSA65 = crypto.sign.mldsa.MLDSA65;
const XWing = crypto.kem.hybrid.MlKem768X25519;
const Sha256 = crypto.hash.sha2.Sha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const XChaCha20Poly1305 = crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const version: u8 = 1;
pub const magic = "LEASE";
pub const magic_reply = "LEASEREPLY";
pub const reply_version: u8 = 1;

/// Labels (LEASE_SPEC §2); the trailing zero byte is part of each.
pub const label = struct {
    pub const sig = "lease/v1/sig\x00";
    pub const device = "lease/v1/device\x00";
    pub const module = "lease/v1/module\x00";
    pub const key = "lease/v1/key\x00";
    pub const key_hash = "lease/v1/keyhash\x00";
    pub const pop = "lease/v1/pop\x00";
    pub const offline = "lease/v1/offline\x00";
};

/// Sizes and limits (LEASE_SPEC §3, §7).
pub const size = struct {
    pub const id = 16;
    pub const device_pub = 1216;
    pub const device_seed = 32;
    pub const kem_ct = 1120;
    pub const module_key = 32;
    pub const wrapped = 48;
    pub const ed_sig = 64;
    pub const mldsa_sig = 3309;
    pub const ed_pub = 32;
    pub const mldsa_pub = 1952;
    pub const proof = 32;
    pub const max_features = 256;
    pub const max_modules = 16;
    pub const max_grace: u32 = 30 * 86400;
    pub const clock_skew: u64 = 48 * 3600;
};

comptime {
    std.debug.assert(XWing.PublicKey.encoded_length == size.device_pub);
    std.debug.assert(XWing.EncapsulatedSecret.ciphertext_length == size.kem_ct);
    std.debug.assert(MLDSA65.Signature.encoded_length == size.mldsa_sig);
    std.debug.assert(MLDSA65.PublicKey.encoded_length == size.mldsa_pub);
}

// ───────── format (LEASE_SPEC §3) ─────────

const Reader = struct {
    b: []const u8,
    o: usize = 0,

    const Bad = error{Bad};
    const max_u64: u64 = (1 << 53) - 1;

    fn take(r: *Reader, n: usize) Bad![]const u8 {
        if (n > r.b.len - r.o) return error.Bad;
        defer r.o += n;
        return r.b[r.o..][0..n];
    }
    fn u8_(r: *Reader) Bad!u8 {
        return (try r.take(1))[0];
    }
    fn int(r: *Reader, comptime T: type) Bad!T {
        return std.mem.readInt(T, (try r.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
    fn u64_(r: *Reader) Bad!u64 {
        const v = try r.int(u64);
        if (v > max_u64) return error.Bad;
        return v;
    }
    fn bytes8(r: *Reader) Bad![]const u8 {
        return r.take(try r.u8_());
    }
    fn bytes16(r: *Reader) Bad![]const u8 {
        return r.take(try r.int(u16));
    }
};

pub const Module = struct {
    module_id: u16,
    enc: *const [size.kem_ct]u8,
    wrapped: *const [size.wrapped]u8,
};

/// A decoded lease. Slices point into the bytes it was decoded from.
pub const Lease = struct {
    kid: u8,
    license_id: [size.id]u8,
    device_id: [size.id]u8,
    product: []const u8,
    /// `count` little-endian u16, strictly ascending.
    features_raw: []const u8,
    issued_at: u64,
    expires_at: u64,
    grace_s: u32,
    device_pub: *const [size.device_pub]u8,
    modules_buf: [size.max_modules]Module,
    modules_len: u8,
    watermark: [size.id]u8,

    pub fn featureCount(l: *const Lease) usize {
        return l.features_raw.len / 2;
    }
    pub fn feature(l: *const Lease, i: usize) u16 {
        return std.mem.readInt(u16, l.features_raw[2 * i ..][0..2], .little);
    }
    pub fn hasFeature(l: *const Lease, f: u16) bool {
        for (0..l.featureCount()) |i| if (l.feature(i) == f) return true;
        return false;
    }
    pub fn modules(l: *const Lease) []const Module {
        return l.modules_buf[0..l.modules_len];
    }
    pub fn module(l: *const Lease, id: u16) ?Module {
        for (l.modules()) |m| if (m.module_id == id) return m;
        return null;
    }
};

pub const Decoded = struct {
    lease: Lease,
    body: []const u8,
    sig_ed25519: *const [size.ed_sig]u8,
    sig_mldsa65: *const [size.mldsa_sig]u8,
};

fn isProduct(b: []const u8) bool {
    if (b.len < 1 or b.len > 64) return false;
    for (b) |c| switch (c) {
        'a'...'z', '0'...'9', '.', '_', '-' => {},
        else => return false,
    };
    return true;
}

/// Parse a lease strictly; null on any format error.
pub fn decode(wire: []const u8) ?Decoded {
    return decodeInner(wire) catch null;
}

fn decodeInner(wire: []const u8) Reader.Bad!Decoded {
    var r = Reader{ .b = wire };
    if (!std.mem.eql(u8, try r.take(magic.len), magic) or try r.u8_() != version) return error.Bad;
    var l: Lease = undefined;
    l.kid = try r.u8_();
    l.license_id = (try r.take(size.id))[0..size.id].*;
    l.device_id = (try r.take(size.id))[0..size.id].*;
    l.product = try r.bytes8();
    if (!isProduct(l.product)) return error.Bad;
    const nf = try r.int(u16);
    if (nf > size.max_features) return error.Bad;
    l.features_raw = try r.take(2 * @as(usize, nf));
    for (1..@max(nf, 1)) |i| if (l.feature(i) <= l.feature(i - 1)) return error.Bad;
    l.issued_at = try r.u64_();
    l.expires_at = try r.u64_();
    l.grace_s = try r.int(u32);
    if (l.expires_at <= l.issued_at or l.grace_s > size.max_grace) return error.Bad;
    const pub_ = try r.bytes16();
    if (pub_.len != size.device_pub) return error.Bad;
    l.device_pub = pub_[0..size.device_pub];
    const nm = try r.u8_();
    if (nm > size.max_modules) return error.Bad;
    l.modules_len = nm;
    for (0..nm) |i| {
        const id = try r.int(u16);
        const enc = try r.bytes16();
        const wrapped = try r.bytes16();
        if (enc.len != size.kem_ct or wrapped.len != size.wrapped) return error.Bad;
        if (i > 0 and id <= l.modules_buf[i - 1].module_id) return error.Bad;
        l.modules_buf[i] = .{ .module_id = id, .enc = enc[0..size.kem_ct], .wrapped = wrapped[0..size.wrapped] };
    }
    l.watermark = (try r.take(size.id))[0..size.id].*;
    const body = wire[0..r.o];
    const ed = try r.take(size.ed_sig);
    const ml = try r.bytes16();
    if (ml.len != size.mldsa_sig or r.o != wire.len) return error.Bad;
    return .{ .lease = l, .body = body, .sig_ed25519 = ed[0..size.ed_sig], .sig_mldsa65 = ml[0..size.mldsa_sig] };
}

// ───────── check (LEASE_SPEC §4, §7) ─────────

pub const Status = enum {
    ok,
    grace,
    need_renew,
    invalid,

    /// Full mode is on.
    pub fn works(s: Status) bool {
        return s == .ok or s == .grace;
    }
};

pub const Reason = enum { format, kid, signature, device, product, clock, expired };

/// A signing key built into the program.
pub const TrustedKey = struct {
    kid: u8,
    ed25519: [size.ed_pub]u8,
    mldsa65: [size.mldsa_pub]u8,
};

pub const CheckInput = struct {
    wire: []const u8,
    /// Unix seconds, the device clock.
    now: u64,
    /// The stored maximum of `now` from earlier checks, 0 if none.
    last_seen: u64,
    /// This device's X-Wing public key.
    device_pub: *const [size.device_pub]u8,
    product: []const u8,
    keys: []const TrustedKey,
};

pub const CheckResult = struct {
    status: Status,
    reason: ?Reason,
    /// Store it with the lease, unless the status is `invalid`.
    last_seen: u64,
    lease: ?Lease,
};

fn verifySigs(k: *const TrustedKey, d: *const Decoded) bool {
    const pk = Ed25519.PublicKey.fromBytes(k.ed25519) catch return false;
    var ev = Ed25519.Signature.fromBytes(d.sig_ed25519.*).verifier(pk) catch return false;
    ev.update(label.sig);
    ev.update(d.body);
    ev.verifyStrict() catch return false;
    const mpk = MLDSA65.PublicKey.fromBytes(k.mldsa65) catch return false;
    const msig = MLDSA65.Signature.fromBytes(d.sig_mldsa65.*) catch return false;
    var mv = msig.verifier(mpk) catch return false;
    mv.update(label.sig);
    mv.update(d.body);
    mv.verify() catch return false;
    return true;
}

/// Check the stored lease at start. The step order is normative.
pub fn check(i: CheckInput) CheckResult {
    const bad = struct {
        fn f(in: CheckInput, reason: Reason, lease: ?Lease) CheckResult {
            return .{ .status = .invalid, .reason = reason, .last_seen = in.last_seen, .lease = lease };
        }
    }.f;
    const d = decode(i.wire) orelse return bad(i, .format, null);
    const key = for (i.keys) |*k| {
        if (k.kid == d.lease.kid) break k;
    } else return bad(i, .kid, null);
    if (!verifySigs(key, &d)) return bad(i, .signature, null);
    const l = d.lease;
    if (!std.mem.eql(u8, l.device_pub, i.device_pub) or !std.mem.eql(u8, &l.device_id, &deviceId(i.device_pub)))
        return bad(i, .device, l);
    if (!std.mem.eql(u8, l.product, i.product)) return bad(i, .product, l);
    // never shrink last_seen: a rolled-back clock must not buy time
    const last_seen = @max(i.last_seen, i.now);
    var r = CheckResult{ .status = .ok, .reason = null, .last_seen = last_seen, .lease = l };
    if (i.now + size.clock_skew < @max(l.issued_at, i.last_seen)) {
        r.status = .need_renew;
        r.reason = .clock;
    } else if (i.now < l.expires_at) {
        r.status = .ok;
    } else if (i.now < l.expires_at + l.grace_s) {
        r.status = .grace;
    } else {
        r.status = .need_renew;
        r.reason = .expired;
    }
    return r;
}

/// Check a lease that is about to replace the stored one (activation,
/// renewal, offline reply): `check` with `last_seen = 0`, because the
/// server's signed `issued_at` is trusted. Store the new lease and the
/// returned `last_seen` only when the status is not `invalid`.
pub fn install(i: CheckInput) CheckResult {
    var j = i;
    j.last_seen = 0;
    return check(j);
}

// ───────── device (LEASE_SPEC §5, §6, §10, §11) ─────────

/// SHA-256("lease/v1/device\0" ‖ device_pub)[0..16].
pub fn deviceId(device_pub: *const [size.device_pub]u8) [size.id]u8 {
    var h = Sha256.init(.{});
    h.update(label.device);
    h.update(device_pub);
    return h.finalResult()[0..size.id].*;
}

const AeadKey = struct { key: [32]u8, nonce: [24]u8 };

fn aeadKey(ss: [32]u8, parts: []const []const u8) AeadKey {
    const prk = HkdfSha256.extract("", &ss);
    var info: [64]u8 = undefined;
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(info[n..][0..p.len], p);
        n += p.len;
    }
    var okm: [56]u8 = undefined;
    HkdfSha256.expand(&okm, info[0..n], prk);
    return .{ .key = okm[0..32].*, .nonce = okm[32..56].* };
}

pub const ReplyError = error{ Short, Magic, Version, Tag };

/// This device's X-Wing key pair. The seed is 32 random bytes made once on
/// the device and kept there; it never leaves the machine.
pub const Device = struct {
    kp: XWing.KeyPair,
    public: [size.device_pub]u8,
    id: [size.id]u8,

    pub fn fromSeed(seed: [size.device_seed]u8) !Device {
        const kp = try XWing.KeyPair.generateDeterministic(seed);
        const public = kp.public_key.toBytes();
        return .{ .kp = kp, .public = public, .id = deviceId(&public) };
    }

    fn decaps(d: *const Device, enc: *const [size.kem_ct]u8) ?[32]u8 {
        return d.kp.secret_key.decaps(enc) catch null;
    }

    /// The key of a paid module; null if the tag does not match (another
    /// device, license or module).
    pub fn unwrapModuleKey(d: *const Device, license_id: *const [size.id]u8, m: Module) ?[size.module_key]u8 {
        const ss = d.decaps(m.enc) orelse return null;
        var id_le: [2]u8 = undefined;
        std.mem.writeInt(u16, &id_le, m.module_id, .little);
        const k = aeadKey(ss, &.{ label.module, &id_le, license_id, &d.id });
        var out: [size.module_key]u8 = undefined;
        XChaCha20Poly1305.decrypt(&out, m.wrapped[0..32], m.wrapped[32..48].*, "", k.nonce, k.key) catch return null;
        return out;
    }

    /// The answer to a renewal challenge: HMAC-SHA256(ss, "lease/v1/pop\0" ‖ token).
    pub fn prove(d: *const Device, enc: []const u8, token: []const u8) ?[size.proof]u8 {
        if (enc.len != size.kem_ct) return null;
        const ss = d.decaps(enc[0..size.kem_ct]) orelse return null;
        var mac = HmacSha256.init(&ss);
        mac.update(label.pop);
        mac.update(token);
        var out: [size.proof]u8 = undefined;
        mac.final(&out);
        return out;
    }

    /// Bytes `openReply` needs for a reply of this length.
    pub fn replyLeaseLen(reply_len: usize) usize {
        const head = magic_reply.len + 1 + size.kem_ct + 16;
        return if (reply_len > head) reply_len - head else 0;
    }

    /// The lease inside an offline reply, written into `out`
    /// (`replyLeaseLen(reply.len)` bytes); check it with `install`.
    pub fn openReply(d: *const Device, license_id: *const [size.id]u8, reply: []const u8, out: []u8) ReplyError![]u8 {
        const head = magic_reply.len + 1;
        if (reply.len < head + size.kem_ct + 16) return error.Short;
        if (!std.mem.eql(u8, reply[0..magic_reply.len], magic_reply)) return error.Magic;
        if (reply[magic_reply.len] != reply_version) return error.Version;
        const ss = d.decaps(reply[head..][0..size.kem_ct]) orelse return error.Tag;
        const k = aeadKey(ss, &.{ label.offline, license_id, &d.id });
        const ct = reply[head + size.kem_ct ..];
        const m = out[0 .. ct.len - 16];
        XChaCha20Poly1305.decrypt(m, ct[0 .. ct.len - 16], ct[ct.len - 16 ..][0..16].*, "", k.nonce, k.key) catch return error.Tag;
        return m;
    }
};

// ───────── license key (LEASE_SPEC §8) ─────────

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub const KeyError = error{ Length, Symbol, Check };

pub const ParsedKey = struct {
    /// The 20 data symbols: what the server hashes.
    data: [20]u8,
    /// The canonical form: prefix, then five groups of five.
    buf: [8 + 30]u8,
    len: usize,

    pub fn key(p: *const ParsedKey) []const u8 {
        return p.buf[0..p.len];
    }
};

fn checkOf(data: *const [20]u8) [5]u8 {
    var h = Sha256.init(.{});
    h.update(label.key);
    h.update(data);
    const d = h.finalResult();
    var out: [5]u8 = undefined;
    var acc: u32 = 0;
    var bits: u5 = 0;
    var i: usize = 0;
    for (&out) |*o| {
        if (bits < 5) {
            acc = acc << 8 | d[i];
            i += 1;
            bits += 8;
        }
        o.* = alphabet[(acc >> (bits - 5)) & 31];
        bits -= 5;
        acc &= (@as(u32, 1) << bits) - 1;
    }
    return out;
}

/// Tolerant input: case, spaces and dashes, the prefix optional, O → 0,
/// I and L → 1. `prefix`: 1–8 of [A-Z0-9].
pub fn parseKey(typed: []const u8, prefix: []const u8) KeyError!ParsedKey {
    std.debug.assert(prefix.len >= 1 and prefix.len <= 8);
    var s: [64]u8 = undefined;
    var n: usize = 0;
    for (typed) |c| switch (c) {
        ' ', '\t', '\r', '\n', '-' => {},
        else => {
            if (n == s.len) return error.Length;
            s[n] = std.ascii.toUpper(c);
            n += 1;
        },
    };
    var body: []u8 = s[0..n];
    if (std.mem.startsWith(u8, body, prefix) and body.len == prefix.len + 25) body = body[prefix.len..];
    for (body) |*c| c.* = switch (c.*) {
        'O' => '0',
        'I', 'L' => '1',
        else => c.*,
    };
    if (body.len != 25) return error.Length;
    for (body) |c| if (std.mem.indexOfScalar(u8, alphabet, c) == null) return error.Symbol;
    const data = body[0..20];
    if (!std.mem.eql(u8, body[20..25], &checkOf(data))) return error.Check;
    var p = ParsedKey{ .data = data.*, .buf = undefined, .len = 0 };
    @memcpy(p.buf[0..prefix.len], prefix);
    p.len = prefix.len;
    for (0..5) |g| {
        p.buf[p.len] = '-';
        @memcpy(p.buf[p.len + 1 ..][0..5], body[g * 5 ..][0..5]);
        p.len += 6;
    }
    return p;
}

/// What the server stores: SHA-256("lease/v1/keyhash\0" ‖ data).
pub fn keyHash(data: *const [20]u8) [32]u8 {
    var h = Sha256.init(.{});
    h.update(label.key_hash);
    h.update(data);
    return h.finalResult();
}
