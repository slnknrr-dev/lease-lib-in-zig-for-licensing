//! ML-DSA-65 verification only (FIPS 204, pure ML-DSA, empty context). std 0.14.1 has no ML-DSA; signing stays on the server.
//! verify → pkDecode · sigDecode (norm, HintBitUnpack) · ExpandA · SampleInBall · NTT · UseHint · w1Encode → c̃ == c̃'.
//! Checked against noble verdicts on (vectors/mldsa65.json).

const std = @import("std");
const Shake128 = std.crypto.hash.sha3.Shake128;
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const public_key_length = 1952;
pub const signature_length = 3309;

const q: i32 = 8380417;
const d = 13;
const tau = 49;
const ctilde_len = 48; // λ/4, λ = 192
const gamma1: i32 = 1 << 19;
const gamma2: i32 = (q - 1) / 32;
const k = 6;
const l = 5;
const beta: i32 = tau * 4; // τ·η
const omega = 55;

const Poly = [256]i32; // coefficients in [0, q)

const zetas: [256]i32 = blk: {
    @setEvalBranchQuota(1_000_000);
    var z: [256]i32 = undefined;
    for (0..256) |i| z[i] = @intCast(powmod(1753, @bitReverse(@as(u8, @intCast(i)))));
    break :blk z;
};

fn powmod(base: i64, exp: u64) i64 {
    var r: i64 = 1;
    var b = @mod(base, q);
    var e = exp;
    while (e > 0) : (e >>= 1) {
        if (e & 1 == 1) r = @mod(r * b, q);
        b = @mod(b * b, q);
    }
    return r;
}

inline fn mul(a: i32, b: i32) i32 {
    return @intCast(@mod(@as(i64, a) * b, q));
}
inline fn add(a: i32, b: i32) i32 {
    const s = a + b;
    return if (s >= q) s - q else s;
}
inline fn sub(a: i32, b: i32) i32 {
    const s = a - b;
    return if (s < 0) s + q else s;
}

fn ntt(w: *Poly) void {
    var m: usize = 0;
    var len: usize = 128;
    while (len >= 1) : (len /= 2) {
        var start: usize = 0;
        while (start < 256) : (start += 2 * len) {
            m += 1;
            const z = zetas[m];
            for (start..start + len) |j| {
                const t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
        }
    }
}

fn invNtt(w: *Poly) void {
    var m: usize = 256;
    var len: usize = 1;
    while (len < 256) : (len *= 2) {
        var start: usize = 0;
        while (start < 256) : (start += 2 * len) {
            m -= 1;
            const z = q - zetas[m];
            for (start..start + len) |j| {
                const t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
        }
    }
    for (w) |*c| c.* = mul(8347681, c.*); // 256^-1 mod q
}

/// Little-endian bit unpacking: 256 values of `bits` bits each (FIPS 204 SimpleBitUnpack / BitUnpack)
fn unpack(comptime bits: u6, src: []const u8, out: *[256]u32) void {
    var acc: u64 = 0;
    var n: u6 = 0;
    var bi: usize = 0;
    for (out) |*o| {
        while (n < bits) : (n += 8) {
            acc |= @as(u64, src[bi]) << n;
            bi += 1;
        }
        o.* = @intCast(acc & ((@as(u64, 1) << bits) - 1));
        acc >>= bits;
        n -= bits;
    }
}

/// RejNTTPoly(ρ ‖ s ‖ r): uniform polynomial already in the NTT domain (FIPS 204 Alg. 30, 32)
fn rejNtt(rho: *const [32]u8, s: u8, r: u8, a: *Poly) void {
    var h = Shake128.init(.{});
    h.update(rho);
    h.update(&[_]u8{ s, r });
    var buf: [168]u8 = undefined;
    var j: usize = 0;
    while (j < 256) {
        h.squeeze(&buf);
        var i: usize = 0;
        while (i + 3 <= buf.len and j < 256) : (i += 3) {
            const t = @as(i32, buf[i]) | (@as(i32, buf[i + 1]) << 8) | (@as(i32, buf[i + 2] & 0x7f) << 16);
            if (t < q) {
                a[j] = t;
                j += 1;
            }
        }
    }
}

/// SampleInBall(c̃): τ coefficients ±1 (FIPS 204 Alg. 29)
fn sampleInBall(ct: *const [ctilde_len]u8, c: *Poly) void {
    c.* = [_]i32{0} ** 256;
    var h = Shake256.init(.{});
    h.update(ct);
    var sb: [8]u8 = undefined;
    h.squeeze(&sb);
    const signs = std.mem.readInt(u64, &sb, .little);
    var bit: u6 = 0;
    var i: usize = 256 - tau;
    while (i < 256) : (i += 1) {
        var jb: [1]u8 = undefined;
        while (true) {
            h.squeeze(&jb);
            if (jb[0] <= i) break;
        }
        const j = jb[0];
        c[i] = c[j];
        c[j] = if ((signs >> bit) & 1 == 1) q - 1 else 1;
        bit += 1;
    }
}

/// HintBitUnpack: false on any malformed encoding (FIPS 204 Alg. 21)
fn hintUnpack(y: *const [omega + k]u8, h: *[k][256]bool) bool {
    for (h) |*row| row.* = [_]bool{false} ** 256;
    var index: usize = 0;
    for (0..k) |i| {
        const cnt: usize = y[omega + i];
        if (cnt < index or cnt > omega) return false;
        const first = index;
        while (index < cnt) : (index += 1) {
            if (index > first and y[index - 1] >= y[index]) return false;
            h[i][y[index]] = true;
        }
    }
    for (y[index..omega]) |b| if (b != 0) return false;
    return true;
}

/// UseHint with Decompose for γ2 = (q−1)/32: r1 in [0, 16) (FIPS 204 Alg. 36, 40)
fn useHint(hint: bool, r: i32) i32 {
    const alpha = 2 * gamma2;
    var r0 = @mod(r, alpha);
    if (r0 > @divExact(alpha, 2)) r0 -= alpha;
    var r1: i32 = undefined;
    if (r - r0 == q - 1) {
        r1 = 0;
        r0 -= 1;
    } else {
        r1 = @divExact(r - r0, alpha);
    }
    if (!hint) return r1;
    return if (r0 > 0) @mod(r1 + 1, 16) else @mod(r1 - 1, 16);
}

/// Verify `sig` over the concatenation of `msg_parts` (pure ML-DSA, empty context). Never errors: malformed → false.
pub fn verify(pk: *const [public_key_length]u8, msg_parts: []const []const u8, sig: *const [signature_length]u8) bool {
    const rho = pk[0..32];
    const ct = sig[0..ctilde_len];

    var z: [l]Poly = undefined;
    var raw: [256]u32 = undefined;
    for (0..l) |i| {
        unpack(20, sig[ctilde_len + 640 * i ..][0..640], &raw);
        for (raw, 0..) |v, j| {
            const zi = gamma1 - @as(i32, @intCast(v));
            if (@abs(zi) >= gamma1 - beta) return false; // ‖z‖∞ < γ1 − β
            z[i][j] = @mod(zi, q);
        }
        ntt(&z[i]);
    }
    var h: [k][256]bool = undefined;
    if (!hintUnpack(sig[ctilde_len + 640 * l ..][0 .. omega + k], &h)) return false;

    var tr: [64]u8 = undefined;
    Shake256.hash(pk, &tr, .{});
    var mu: [64]u8 = undefined;
    var hm = Shake256.init(.{});
    hm.update(&tr);
    hm.update(&[_]u8{ 0, 0 }); // M' = 0 ‖ |ctx| = 0 ‖ M
    for (msg_parts) |p| hm.update(p);
    hm.squeeze(&mu);

    var c: Poly = undefined;
    sampleInBall(ct, &c);
    ntt(&c);

    var w1: [k * 128]u8 = undefined;
    for (0..k) |r| {
        var acc = [_]i32{0} ** 256;
        var a: Poly = undefined;
        for (0..l) |s| {
            rejNtt(rho, @intCast(s), @intCast(r), &a);
            for (0..256) |j| acc[j] = add(acc[j], mul(a[j], z[s][j]));
        }
        var t: Poly = undefined;
        unpack(10, pk[32 + 320 * r ..][0..320], &raw);
        for (raw, 0..) |v, j| t[j] = @as(i32, @intCast(v)) << d; // t1·2^d < q
        ntt(&t);
        for (0..256) |j| acc[j] = sub(acc[j], mul(c[j], t[j]));
        invNtt(&acc);
        for (0..128) |j| {
            const lo: u8 = @intCast(useHint(h[r][2 * j], acc[2 * j]));
            const hi: u8 = @intCast(useHint(h[r][2 * j + 1], acc[2 * j + 1]));
            w1[r * 128 + j] = lo | (hi << 4);
        }
    }

    var ct2: [ctilde_len]u8 = undefined;
    var hc = Shake256.init(.{});
    hc.update(&mu);
    hc.update(&w1);
    hc.squeeze(&ct2);
    return std.crypto.timing_safe.eql([ctilde_len]u8, ct.*, ct2);
}
