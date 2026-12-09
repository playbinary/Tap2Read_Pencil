#!/usr/bin/env python3
"""
BNL file tool - Bookin / Albi reading-pen format.

Reverse-engineered format summary:

  Header (variable length, ends where the first MP3 frame begins):
    0x0000  u32  dkey        - XOR key for header pointers
    0x0004  ...  pointer table (each pointer = stored ^ dkey, 0xFFFFFFFF = none)
    0x0140  u32  prekey_dw   - copy of first 4 prekey bytes
    0x0144  16B  prekey      - seed for the audio key
    ...          plaintext version strings etc.

  Audio (rest of file):
    Continuous stream of MP3 frames, XOR-encrypted with a 512-byte key.
    512-byte key derived from the 16-byte prekey + 8-bit k3 modifier:
        real_pre[i] = (prekey[i] + k3) & 0xFF
        key[block*64 + i*4 + KEYGEN_TBL[i][block]] = real_pre[i]
    XOR is symmetric; bytes 0x00, 0xFF, == key, == key^0xFF are skipped.
    k3 is NOT derivable from dkey in Bookin files (unlike Albi), so it is
    brute-forced by maximizing valid MP3 frame headers.

Commands:
  python3 bnl_tool.py info file.bnl [file2.bnl ...]
  python3 bnl_tool.py extract file.bnl -o audio.bin
  python3 bnl_tool.py combine a.bnl b.bnl [c.bnl ...] -o combined.bnl
  python3 bnl_tool.py rekey file.bnl -o out.bnl [--k3 0xNN]
"""

import argparse
import os
import struct
import sys

KEYGEN_TBL = [
    [0, 1, 1, 2, 0, 1, 1, 2],
    [3, 3, 2, 1, 1, 2, 2, 1],
    [2, 2, 3, 1, 2, 2, 3, 1],
    [1, 0, 0, 0, 1, 0, 0, 0],
    [1, 2, 0, 1, 1, 2, 0, 1],
    [1, 2, 0, 2, 1, 2, 2, 2],
    [2, 1, 0, 0, 2, 1, 0, 0],
    [2, 3, 2, 2, 2, 3, 2, 2],
    [3, 0, 3, 1, 3, 0, 3, 1],
    [0, 0, 1, 1, 0, 3, 1, 1],
    [2, 2, 3, 0, 2, 2, 3, 1],
    [3, 1, 0, 0, 3, 1, 0, 0],
    [3, 3, 0, 2, 3, 3, 1, 2],
    [1, 2, 0, 0, 1, 2, 0, 0],
    [2, 1, 0, 3, 2, 1, 3, 3],
    [0, 0, 0, 0, 0, 0, 0, 0],
]


def keygen(prekey, k3):
    """Derive the 512-byte audio key from a 16-byte prekey and k3."""
    real = [(b + k3) & 0xFF for b in prekey]
    key = [0] * 512
    for p in range(16):
        for block in range(8):
            key[block * 64 + p * 4 + KEYGEN_TBL[p][block]] = real[p]
    return bytes(key)


def crypt(data, key, base=0):
    """Symmetric XOR crypt. Key index = (base + i) % 512.

    Bytes 0x00, 0xFF, == key byte, == key byte ^ 0xFF are left untouched.
    """
    out = bytearray(len(data))
    for i in range(len(data)):
        b = data[i]
        kb = key[(base + i) % 512]
        if kb and b and b != 0xFF and b != kb and b != (kb ^ 0xFF):
            out[i] = b ^ kb
        else:
            out[i] = b
    return bytes(out)


def is_mp3_frame(b1, b2, b3=None):
    """True if bytes form a plausible MP3 frame header start.

    A 2-byte check alone cannot uniquely determine k3: all valid second
    bytes share the top 3 bits, so any key delta < 0x20 looks identical.
    Passing b3 adds bitrate-index (1..14) and sample-rate (0..2) checks.
    """
    if b1 != 0xFF or (b2 & 0xE0) != 0xE0:
        return False
    version = (b2 >> 3) & 0x03
    layer = (b2 >> 1) & 0x03
    if version == 1 or layer == 0:
        return False
    if b3 is None:
        return True
    bitrate_idx = (b3 >> 4) & 0x0F
    samplerate_idx = (b3 >> 2) & 0x03
    return 1 <= bitrate_idx <= 14 and samplerate_idx != 3


def _d1(b, kb):
    if kb and b and b != 0xFF and b != kb and b != (kb ^ 0xFF):
        return b ^ kb
    return b


def count_plain_frames(plain):
    """Count valid MP3 frame headers in plaintext audio (any byte offset)."""
    n = 0
    i = plain.find(b'\xff')
    last = len(plain) - 3
    while 0 <= i <= last:
        if is_mp3_frame(plain[i], plain[i + 1], plain[i + 2]):
            n += 1
        i = plain.find(b'\xff', i + 1)
    return n


def find_best_k3(data, prekey, scan_start=0x10000, scan_size=0x30000):
    """Brute-force k3 by maximizing valid MP3 frame headers in a scan window."""
    region = bytes(data[scan_start:min(len(data), scan_start + scan_size)])
    best_k3, best_n = 0, -1
    for k3 in range(256):
        key = keygen(prekey, k3)
        n = 0
        for i in range(0, len(region) - 2, 2):
            if is_mp3_frame(_d1(region[i], key[(scan_start + i) % 512]),
                            _d1(region[i + 1], key[(scan_start + i + 1) % 512]),
                            _d1(region[i + 2], key[(scan_start + i + 2) % 512])):
                n += 1
        if n > best_n:
            best_n, best_k3 = n, k3
    return best_k3


def _density(data, key, start, base, window=0x8000):
    end = min(len(data), start + window)
    sub = data[start:end]
    if len(sub) < 4:
        return 0
    dec = crypt(sub, key, base=base)
    n = 0
    for i in range(0, len(dec) - 2):
        if is_mp3_frame(dec[i], dec[i + 1], dec[i + 2]):
            n += 1
    return n


def detect_layout(data, key, scan_lo=0x10000, scan_hi=0x40000):
    """Detect where audio starts and how the key is aligned.

    Two conventions are possible:
      'abs'     - key index = absolute file offset (base = audio_start)
      'restart' - key index restarts at 0 at the beginning of audio (base = 0)

    Any offset inside the audio stream decrypts correctly under 'abs', so the
    earliest candidate whose frame density is close to the best density is
    the real audio start.

    Returns (audio_start, mode).
    """
    scan_hi = min(scan_hi, len(data) - 3)
    candidates = set()

    # Hypothesis 1: absolute alignment. Positions align with key[i % 512].
    for i in range(scan_lo, scan_hi):
        if is_mp3_frame(_d1(data[i], key[i % 512]),
                        _d1(data[i + 1], key[(i + 1) % 512]),
                        _d1(data[i + 2], key[(i + 2) % 512])):
            candidates.add(i)
            if len(candidates) >= 64:
                break

    # Hypothesis 2: key restarts at audio start. Test key[0], key[1] at each pos.
    hits = 0
    for i in range(scan_lo, scan_hi):
        if is_mp3_frame(_d1(data[i], key[0]), _d1(data[i + 1], key[1]),
                        _d1(data[i + 2], key[2])):
            candidates.add(i)
            hits += 1
            if hits >= 64:
                break

    if not candidates:
        return scan_lo, 'abs'

    scored = []
    for cand in candidates:
        for mode in ('abs', 'restart'):
            base = cand if mode == 'abs' else 0
            scored.append((cand, mode, _density(data, key, cand, base)))

    best_d = max(s[2] for s in scored)
    if best_d <= 0:
        return min(candidates), 'abs'

    # Earliest candidate that performs nearly as well as the best one.
    threshold = best_d * 0.5
    good = [s for s in scored if s[2] >= threshold]
    good.sort(key=lambda s: (s[0], -s[2]))
    return good[0][0], good[0][1]


class BNLFile:
    def __init__(self, path):
        self.path = path
        self.name = os.path.basename(path)
        with open(path, 'rb') as f:
            self.data = f.read()
        self.size = len(self.data)
        if self.size < 0x160:
            raise ValueError(f"{self.name}: too small to be a BNL file")

        self.dkey = struct.unpack_from('<I', self.data, 0)[0]
        self.prekey_dw = struct.unpack_from('<I', self.data, 0x140)[0]
        self.prekey = list(self.data[0x144:0x154])
        self.k3 = find_best_k3(self.data, self.prekey)
        self.key = keygen(self.prekey, self.k3)
        self.audio_start, self.mode = detect_layout(self.data, self.key)
        self.header = self.data[:self.audio_start]
        self._plain = None
        self._frames = None

        self.version = None
        pos = self.data.find(b'Ver')
        if 0 <= pos < self.audio_start:
            self.version = bytes(self.data[pos:pos + 32])

    @property
    def frame_count(self):
        if self._frames is None:
            self._frames = count_plain_frames(self.decrypted_audio())
        return self._frames

    def info(self, verbose=True):
        print(f"File: {self.name}")
        print(f"  size        : 0x{self.size:08X} ({self.size:,} bytes, {self.size / 1048576:.1f} MB)")
        print(f"  dkey        : 0x{self.dkey:08X}")
        print(f"  prekey      : {' '.join(f'{b:02X}' for b in self.prekey)}")
        print(f"  k3          : 0x{self.k3:02X}  (brute-forced)")
        print(f"  audio start : 0x{self.audio_start:08X} ({self.audio_start:,} bytes header)")
        print(f"  audio size  : {self.size - self.audio_start:,} bytes")
        print(f"  key align   : {self.mode}")
        print(f"  mp3 frames  : {self.frame_count}")
        if verbose and self.version:
            print(f"  version     : {self.version!r}")

    def decrypted_audio(self):
        """Return decrypted audio bytes (plaintext MP3 stream)."""
        if self._plain is None:
            base = self.audio_start if self.mode == 'abs' else 0
            self._plain = crypt(self.data[self.audio_start:], self.key, base=base)
        return self._plain

    def encrypted_audio(self):
        return self.data[self.audio_start:]


def cmd_info(args):
    for i, p in enumerate(args.input):
        try:
            f = BNLFile(p)
            f.info()
        except Exception as e:
            print(f"{p}: ERROR {e}")
        if i + 1 < len(args.input):
            print()


def cmd_extract(args):
    f = BNLFile(args.input)
    f.info()
    audio = f.decrypted_audio()
    out = args.output or os.path.splitext(args.input)[0] + '_audio.bin'
    with open(out, 'wb') as fh:
        fh.write(audio)
    print(f"\nDecrypted audio -> {out} ({len(audio):,} bytes)")


def cmd_combine(args):
    if len(args.input) < 2:
        sys.exit("combine needs at least 2 input files")

    files = [BNLFile(p) for p in args.input]
    print(f"=== Combining {len(files)} files ===\n")
    for f in files:
        f.info()
        print()

    parts = []
    total_frames = 0
    for f in files:
        a = f.decrypted_audio()
        parts.append(a)
        total_frames += f.frame_count
        print(f"  {f.name[:60]:60s} {len(a):>12,} bytes  {f.frame_count:>6} frames")

    plain = b''.join(parts)
    print(f"\nTotal plaintext audio: {len(plain):,} bytes, {total_frames} frames")

    tpl = files[0]
    # Encrypt combined stream using the template's alignment convention.
    base = tpl.audio_start if tpl.mode == 'abs' else 0
    enc = crypt(plain, tpl.key, base=base)

    out = args.output or 'combined.bnl'
    with open(out, 'wb') as fh:
        fh.write(tpl.header)
        fh.write(enc)
    print(f"Written: {out} ({os.path.getsize(out):,} bytes)")

    # Verify by re-reading the output with auto-detection.
    print("\n=== Verify ===")
    chk = BNLFile(out)
    chk.info()
    ok = chk.decrypted_audio() == plain
    print(f"\nRoundtrip decrypt match: {'PASS' if ok else 'FAIL'}")
    if ok:
        print(f"Frame count: {chk.frame_count} (sum of inputs: {total_frames})")
    return 0 if ok else 1


def cmd_rekey(args):
    f = BNLFile(args.input)
    f.info()
    plain = f.decrypted_audio()

    prekey = f.prekey
    k3 = f.k3
    if args.prekey:
        prekey = [int(x, 16) for x in args.prekey.split(',')]
    if args.k3 is not None:
        k3 = args.k3
    key = keygen(prekey, k3)

    header = bytearray(f.header)
    struct.pack_into('<I', header, 0x140,
                     prekey[0] | (prekey[1] << 8) | (prekey[2] << 16) | (prekey[3] << 24))
    header[0x144:0x154] = bytes(prekey)

    base = f.audio_start if f.mode == 'abs' else 0
    enc = crypt(plain, key, base=base)
    out = args.output or os.path.splitext(args.input)[0] + '_rekeyed.bnl'
    with open(out, 'wb') as fh:
        fh.write(header)
        fh.write(enc)
    print(f"\nRe-encrypted (k3=0x{k3:02X}) -> {out}")


def main():
    ap = argparse.ArgumentParser(description='BNL (Bookin/Albi pen) tool')
    sub = ap.add_subparsers(dest='cmd')

    p = sub.add_parser('info', help='show file information')
    p.add_argument('input', nargs='+')
    p.set_defaults(func=cmd_info)

    p = sub.add_parser('extract', help='extract decrypted audio')
    p.add_argument('input')
    p.add_argument('-o', '--output')
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser('combine', help='combine multiple BNL files')
    p.add_argument('input', nargs='+')
    p.add_argument('-o', '--output', default='combined.bnl')
    p.set_defaults(func=cmd_combine)

    p = sub.add_parser('rekey', help='re-encrypt with a new key')
    p.add_argument('input')
    p.add_argument('-o', '--output')
    p.add_argument('--k3', type=lambda x: int(x, 0))
    p.add_argument('--prekey', help='comma separated hex bytes')
    p.set_defaults(func=cmd_rekey)

    args = ap.parse_args()
    if not args.cmd:
        ap.print_help()
        return
    sys.exit(args.func(args) or 0)


if __name__ == '__main__':
    main()
