//! X-Wing KEM (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem) over std 0.14.1 primitives:
//! seed 32 → SHAKE256 96 = ML-KEM (d ‖ z) ‖ X25519 sk; ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\").
//! Matches noble ml_kem768_x25519 byte for byte (vectors/keys.json, wrap.json).

const std = @import("std");
// vendored copy: std 0.14.1 derives ML-KEM keys as G(k ‖ d) instead of FIPS 203 G(d ‖ k)
const MlKem = @import("ml_kem.zig").nist.MLKem768;
const X25519 = std.crypto.dh.X25519;
const Shake256 = std.crypto.hash.sha3.Shake256;
const Sha3_256 = std.crypto.hash.sha3.Sha3_256;

pub const seed_length = 32;
pub const public_key_length = MlKem.PublicKey.bytes_length + X25519.public_length; // 1216
pub const ciphertext_length = MlKem.ciphertext_length + X25519.public_length; // 1120
pub const encaps_seed_length = 64;

const label = "\\.//^\\";

const Expanded = struct { kem: MlKem.KeyPair, x_sk: [32]u8, x_pk: [32]u8 };

fn expand(seed: *const [seed_length]u8) !Expanded {
    var e: [96]u8 = undefined;
    Shake256.hash(seed, &e, .{});
    const x_sk = e[64..96].*;
    return .{ .kem = try MlKem.KeyPair.generateDeterministic(e[0..64].*), .x_sk = x_sk, .x_pk = try X25519.recoverPublicKey(x_sk) };
}

fn combine(ss_m: []const u8, ss_x: []const u8, ct_x: []const u8, pk_x: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    var h = Sha3_256.init(.{});
    for ([_][]const u8{ ss_m, ss_x, ct_x, pk_x, label }) |p| h.update(p);
    h.final(&out);
    return out;
}

pub fn publicKey(seed: *const [seed_length]u8) ![public_key_length]u8 {
    const x = try expand(seed);
    return x.kem.public_key.toBytes() ++ x.x_pk;
}

pub fn decaps(seed: *const [seed_length]u8, ct: *const [ciphertext_length]u8) ![32]u8 {
    const x = try expand(seed);
    const ss_m = try x.kem.secret_key.decaps(ct[0..MlKem.ciphertext_length]);
    const ct_x = ct[MlKem.ciphertext_length..][0..32];
    const ss_x = try X25519.scalarmult(x.x_sk, ct_x.*);
    return combine(&ss_m, &ss_x, ct_x, &x.x_pk);
}

/// Deterministic encapsulation; the device never needs it — kept for interop tests against the vectors.
pub fn encaps(pk: *const [public_key_length]u8, eseed: *const [encaps_seed_length]u8) !struct { ss: [32]u8, ct: [ciphertext_length]u8 } {
    const pk_m = try MlKem.PublicKey.fromBytes(pk[0..MlKem.PublicKey.bytes_length]);
    const pk_x = pk[MlKem.PublicKey.bytes_length..][0..32];
    const e = pk_m.encaps(eseed[0..32].*);
    const ek_x = eseed[32..64].*;
    const ct_x = try X25519.recoverPublicKey(ek_x);
    const ss_x = try X25519.scalarmult(ek_x, pk_x.*);
    return .{ .ss = combine(&e.shared_secret, &ss_x, &ct_x, pk_x), .ct = e.ciphertext ++ ct_x };
}
