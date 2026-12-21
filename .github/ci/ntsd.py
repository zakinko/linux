# Self-relative security descriptors, [MS-DTYP] 2.4.6, for the ntfs tests.
import struct

def sid(s):
    p = s.split('-')
    assert p[0] == 'S' and p[1] == '1'
    auth = int(p[2], 0)
    subs = [int(x) for x in p[3:]]
    return struct.pack('<BB', 1, len(subs)) + auth.to_bytes(6, 'big') + \
        b''.join(struct.pack('<I', x) for x in subs)

def ace(t, flags, mask, who, extra=b''):
    body = struct.pack('<I', mask) + sid(who) + extra
    return struct.pack('<BBH', t, flags, 4 + len(body)) + body

def acl(aces, rev=2):
    body = b''.join(aces)
    return struct.pack('<BBHHH', rev, 0, 8 + len(body), len(aces), 0) + body

SR, DP, SP, DI, PD, SI, PS = 0x8000, 0x4, 0x10, 0x400, 0x1000, 0x800, 0x2000

def sd(owner, group, dacl=None, sacl=None, control=0):
    """Owner first, at offset 20, so a test can find the start by it."""
    out = bytearray(20)
    o = sid(owner); g = sid(group)
    off = 20
    oo = off; out += o; off += len(o)
    go = off; out += g; off += len(g)
    so = do = 0
    if sacl is not None:
        control |= SP; so = off; out += sacl; off += len(sacl)
    if dacl is not None:
        control |= DP; do = off; out += dacl; off += len(dacl)
    struct.pack_into('<BBHIIII', out, 0, 1, 0, control | SR, oo, go, so, do)
    return bytes(out)

def parse(b):
    """(control, owner, group, sacl aces, dacl aces) with aces as tuples."""
    def rsid(p):
        n = b[p + 1]
        auth = int.from_bytes(b[p + 2:p + 8], 'big')
        subs = struct.unpack_from('<%dI' % n, b, p + 8)
        return 'S-1-%d' % auth + ''.join('-%d' % x for x in subs)
    def racl(p):
        if not p:
            return None
        _, _, size, cnt, _ = struct.unpack_from('<BBHHH', b, p)
        q = p + 8; r = []
        for _ in range(cnt):
            t, f, s = struct.unpack_from('<BBH', b, q)
            m, = struct.unpack_from('<I', b, q + 4)
            r.append((t, f, m, rsid(q + 8)))
            q += s
        return r
    _, _, c, oo, go, so, do = struct.unpack_from('<BBHIIII', b, 0)
    return (c, rsid(oo) if oo else None, rsid(go) if go else None,
            racl(so) if c & SP else None, racl(do) if c & DP else None)
