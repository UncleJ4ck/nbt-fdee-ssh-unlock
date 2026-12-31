# nbt-fdee-ssh-unlock

Keyless root / SSH on the BMW **HU_NBT** head unit (iDrive 4) over the ENET
diagnostic port. No BMW private key, no race, deterministic. One Python file,
standard library only.

## What the bug is

The head unit runs a diagnostic script only if it carries a valid BMW signature.
That signature is checked with **RSA-1024, exponent e=3, and no PKCS#1 padding**,
and the verifier compares `s^3 mod N` against the **raw script bytes** before it
ever falls back to `MD5(data)`.

Normally you start from the script and have to work the math backwards to find a
matching signature. Working it backwards (a cube root) is the hard problem that
needs BMW's private key. That is the security.

Here it collapses, because the caller controls **both** sides:

1. Pick any `s` with `2^83 < s < 2^85`, so `s^3` is 32 bytes and smaller than
   the modulus `N` (the `mod N` step then changes nothing).
2. Make the script **start with** `LE(s^3)`. Now `s^3 mod N == data` holds by
   construction. The check passes with no key.
3. The first byte of `s^3` is forced to `0x23` (`#`), so `ksh` treats that 32
   bytes of binary as a comment line. Your real commands follow it and run as
   **root**.

From root you start `inetd` and get telnet / ssh with the published NBT root
password.

### Why it is keyless here and nowhere else

The strong gates (SecurityAccess L3 and up) are **not** forgeable this way,
because there the ECU sends you a random seed and makes you sign *that*. You
cannot choose it first, so you are forced back to the cube root, which is the
private key. The script-execution path (RID `0xFDEE`) is the only one that lets
the caller pick both the signature and the signed value.

Contrast **CVE-2018-9322**, which needs a file-write race and a real BMW
script-signing key. This is neither: it is a clean cryptographic forgery.

The forgery technique is not new. It is the RSA e=3, no-padding signature
forgery class first documented in 2006 (CVE-2006-4339). What is specific here is
the target: the NBT head unit's FDEE script routine, reachable in the default
diagnostic session with no SecurityAccess. Known bug class, new place.

### Scope

Confirmed on a real HU_NBT over ENET, default session, no SecurityAccess. This
tool targets the plain NBT (iDrive 4) only.

## Usage

```
python3 fdee_unlock.py selftest            # offline: forge + verify, no car
python3 fdee_unlock.py probe               # is the FDEE handler reachable?
python3 fdee_unlock.py prove               # RAM-only RCE proof + negative control
python3 fdee_unlock.py recon               # read-only system facts
python3 fdee_unlock.py unlock              # start telnet/ssh (reboot undoes it)
python3 fdee_unlock.py persist             # unlock + survive reboot (SYS_DEBUG=1)
python3 fdee_unlock.py run --script x.ksh  # run an arbitrary ksh script as root
```

Options: `--ip` (default link-local `169.254.199.99`), `--marker` (an F150 value
to gate on so you cannot fire at the wrong unit; empty = advisory only). Both
also read from `HU_IP` / `EXPECT_MARKER`.

Start with `selftest` (needs nothing), then `probe` on the car, then `prove`
before anything that changes state.

## Safety design

- **`prove` is the safe demonstration:** it writes a fresh random nonce to
  `/dev/shmem` (RAM, gone on reboot), reads the file before and after, and only
  claims success when the nonce is absent before and present after. That
  before/after pair is the negative control.
- **`unlock` is non-persistent by default;** a reboot reverses it. `persist`
  sets `SYS_DEBUG=1` and is reversed with `debug_flag.sh -s 0`.
- The identity gate refuses to run when `--marker` is set and the unit's F150
  does not match.

## License

MIT. See `LICENSE`. The license covers the code; it does not grant permission to
test any vehicle you are not authorized to test.
