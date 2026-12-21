import errno, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ntsd

def ok(d, c, extra=''):
    print(('PASS: ' if c else 'FAIL: ') + d + (('  ' + extra) if extra and not c else ''))

def ace(t, f, m, who):
    w = who.encode()
    return struct.pack('>4I', t, f, m, len(w)) + w + b'\0' * (-len(w) % 4)
def acl(aces):
    return struct.pack('>I', len(aces)) + b''.join(aces)
def dacl(flag, aces):
    return struct.pack('>2I', flag, len(aces)) + b''.join(aces)
def rd(p, n):
    try:
        return os.getxattr(p, n)
    except OSError as e:
        return e
def refused(p, n, v):
    try:
        os.setxattr(p, n, v)
    except OSError as e:
        return True
    return False

A, D, S = 'system.nfs4_acl', 'system.nfs4_dacl', 'system.nfs4_sacl'
U = 'S-1-5-21-1-2-3-'
ALL = 0x1f01ff

if sys.argv[1] == 'nfs':
    C = sys.argv[2] + '/'
    # f1: a $Secure descriptor, read as acl and as dacl.
    want = [ace(1, 0, 2, U + '1002'), ace(0, 0, 0x1200a9, 'EVERYONE@'),
            ace(0, 0x80, ALL, 'S-1-5-32-544')]
    got = rd(C + 'f1', D)
    ok('f1 dacl: types, SIDs, generic expanded, inherited, DI and PD as flag',
       got == dacl(3, want), repr(got))
    got = rd(C + 'f1', A)
    ok('f1 acl: the same without INHERITED_ACE',
       got == acl(want[:2] + [ace(0, 0, ALL, 'S-1-5-32-544')]), repr(got))
    # d1: inheritance flags and CREATOR OWNER as a SID.
    got = rd(C + 'd1', D)
    ok('d1 dacl: inherit flags, CREATOR OWNER stays a SID',
       got == dacl(0, [ace(0, 0x0b, ALL, 'S-1-3-0'),
                       ace(0, 0x03, 0x1200a9, 'EVERYONE@')]), repr(got))
    # f3: the label ACE is not shown in the sacl.
    got = rd(C + 'f3', S)
    ok('f3 sacl: audit success flag, label not shown',
       got == dacl(0, [ace(2, 0x10, 1, 'EVERYONE@')]), repr(got))
    # f4: a bit with no NFSv4 name makes the ACL unreadable.
    got = rd(C + 'f4', A)
    ok('f4 refused: NT mask bit 9', isinstance(got, OSError), repr(got))
    # c1-c5: corrupted descriptors are errors, not crashes.
    for i in range(1, 6):
        got = rd(C + 'c%d' % i, A)
        ok('c%d corrupt descriptor refused' % i, isinstance(got, OSError),
           repr(got))
    # f2: set through NFS, OWNER@ and GROUP@ become the descriptor's SIDs.
    new = [ace(1, 0, 2, U + '1002'), ace(0, 0, 0x1200a9, 'EVERYONE@'),
           ace(0, 0, ALL, 'OWNER@'), ace(0, 0x40, 0x120089, 'GROUP@')]
    os.setxattr(C + 'f2', D, dacl(2, new))
    got = rd(C + 'f2', D)
    ok('f2 dacl set and read back, OWNER@/GROUP@ as SIDs, PROTECTED',
       got == dacl(2, new[:2] + [ace(0, 0, ALL, U + '1001'),
                                 ace(0, 0, 0x120089, U + '513')]), repr(got))
    os.setxattr(C + 'f2', A, acl([ace(0, 0x3, 0x1200a9, U + '1003')]))
    got = rd(C + 'f2', D)
    ok('f2 acl set keeps the dacl flag',
       got == dacl(2, [ace(0, 0x3, 0x1200a9, U + '1003')]), repr(got))
    os.setxattr(C + 'f3', S, dacl(0, [ace(2, 0x20, 2, 'S-1-5-32-544')]))
    got = rd(C + 'f3', S)
    ok('f3 sacl set and read back', got ==
       dacl(0, [ace(2, 0x20, 2, 'S-1-5-32-544')]), repr(got))
    ok('f3 dacl unchanged by the sacl',
       rd(C + 'f3', D) == dacl(0, [ace(0, 0, ALL, 'EVERYONE@')]))
    # what cannot be written
    g = C + 'f2'
    ok('retention bit refused', refused(g, A, acl([ace(0, 0, 0x200, 'EVERYONE@')])))
    ok('numeric id refused', refused(g, A, acl([ace(0, 0, 1, '1234')])))
    ok('SID with a leading zero refused',
       refused(g, A, acl([ace(0, 0, 1, 'S-1-5-021')])))
    ok('hex authority below 2^32 refused',
       refused(g, A, acl([ace(0, 0, 1, 'S-1-0x000000000005-1')])))
    ok('16 sub-authorities refused',
       refused(g, A, acl([ace(0, 0, 1, 'S-1-5' + '-1' * 16)])))
    ok('audit in the acl attribute refused',
       refused(g, A, acl([ace(2, 0, 1, 'EVERYONE@')])))
    ok('hex authority from 2^32 kept',
       not refused(g, A, acl([ace(0, 0, 1, 'S-1-0x0001000000FF-7')])) and
       rd(g, A) == acl([ace(0, 0, 1, 'S-1-0x0001000000FF-7')]), repr(rd(g, A)))
    os.setxattr(g, A, acl([ace(0, 0, 1, 'EVERYONE@')]))
    # a file the driver itself created has its own descriptor
    n = C + 'new'
    open(n, 'w').close()
    got = rd(n, A)
    ok('new file: the driver\'s Everyone descriptor',
       got == acl([ace(0, 0x3, ALL, 'EVERYONE@')]), repr(got))
    os.setxattr(n, D, dacl(0, [ace(0, 0, 0x1200a9, U + '1004')]))
    ok('new file: set and read back',
       rd(n, D) == dacl(0, [ace(0, 0, 0x1200a9, U + '1004')]))
else:
    V = sys.argv[2] + '/'
    def get(p):
        return ntsd.parse(os.getxattr(V + p, 'system.ntfs_acl'))
    c, o, g, s, d = get('f2')
    ok('ntfs-3g reads f2: owner, group, dacl',
       (o, g, d) == (U + '1001', U + '513', [(0, 0, 1, 'S-1-1-0')]),
       repr((o, g, d)))
    ok('ntfs-3g reads f2: PD kept', bool(c & ntsd.PD), hex(c))
    # ntfs-3g 2022.x cannot read back a descriptor with a SACL it wrote
    # itself (EIO in prep), so look for the SACL in the image instead.
    img = open(sys.argv[3], 'rb').read()
    sacl = ntsd.acl([ntsd.ace(2, 0x80, 2, 'S-1-5-32-544'),
                     ntsd.ace(0x11, 0, 1, 'S-1-16-4096')])
    ok('image holds f3 SACL: new audit ACE then the label kept', sacl in img)
    c, o, g, s, d = get('new')
    ok('ntfs-3g reads new', d == [(0, 0, 0x1200a9, U + '1004')], repr(d))
