# lease-lib (Zig)

The client side of lease v1: licenses leased to a device. A program runs in full mode while it holds a lease signed by the
server (Ed25519 **and** ML-DSA-65), with a term and a grace period, bound to an X-Wing device key that never leaves the machine.
Paid modules ship encrypted; their keys travel inside the lease, wrapped for that one device.

This is the **zig-0.14** branch, for programs built with Zig 0.14.1 (for example, for old Windows: `-Dtarget=x86-windows.xp`).
The standard library of 0.14.1 has no ML-DSA and no X-Wing, and its ML-KEM-768 departs from FIPS 203 twice (key derivation
from a seed, implicit rejection), so this branch carries its own: `src/mldsa65.zig` (verification only), `src/xwing.zig`, and
`src/ml_kem.zig`, the 0.14.1 file with both fixes. Everything else is `std`. The main branch is for Zig 0.17.1, whose standard
library has all three. No allocator: a decoded lease borrows the bytes it was read from.

The format is [LEASE_SPEC.md](https://github.com/slnknrr-dev/lease-lib-in-javascript-for-licensing/blob/main/LEASE_SPEC.md) of the [reference implementation in TypeScript](https://github.com/slnknrr-dev/lease-lib-in-javascript-for-licensing), which also holds the server side. `vectors/` is a copy
of its test vectors, taken at the commit in `SPEC_SOURCE`; `zig build test` runs every one of them, ML-DSA-65 differential cases included.

## Use

```sh
zig fetch --save git+https://github.com/slnknrr-dev/lease-lib-in-zig-for-licensing#zig-0.14
```

```zig
const lease = @import("lease"); // b.dependency("lease_lib", .{}).module("lease")

const device = try lease.Device.fromSeed(seed); // 32 random bytes, made once, kept on the machine

// at every start
const r = lease.check(.{
    .wire = stored_lease, .now = unix_now, .last_seen = stored_last_seen,
    .device_pub = &device.public, .product = "my-app", .keys = &keys,
});
if (r.status.works()) {
    const l = r.lease.?;
    const key = device.unwrapModuleKey(&l.license_id, l.module(7).?);
}
// store r.last_seen unless r.status is .invalid; on .need_renew, renew:
//   online:  device.prove(enc, token) answers the server's challenge
//   offline: device.openReply(&license_id, reply_file, buf)
// and check the new lease with lease.install(), which resets last_seen.
```

`lease.parseKey(typed, "SLNK")` reads the license key a person types (case, spaces and dashes do not matter).

## Develop

```sh
zig build test
```

To follow a change of the format: copy `vectors/` from the reference implementation whole, write its commit hash into
`SPEC_SOURCE`, run the tests.

## License

MIT
