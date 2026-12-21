#!/bin/sh
# ntfs3 mounted acl=0 gives nfsd the NT ACLs in $Secure as NFSv4 ACLs.  An
# NTFS volume from mkntfs, exported over NFSv4.2; the checks are in the
# python below.
set -u
uname -r

B=/run/ntfs3
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/a $B/srv2 $B/c
truncate -s 64M $B/img
mkntfs -F -Q -q $B/img 2>/dev/null || { echo "FAIL: mkntfs"; exit 1; }
truncate -s 64M $B/img2
mkntfs -F -Q -q $B/img2 2>/dev/null
mount -t ntfs3 -o loop,acl=0,uid=0,gid=0 $B/img $B/srv || { dmesg | tail -30; echo "FAIL: mount ntfs3"; exit 1; }
# The default, with POSIX ACLs: nothing changes there.
mount -t ntfs3 -o loop $B/img2 $B/srv2 || { dmesg | tail -30; echo "FAIL: mount ntfs3 acl"; exit 1; }
: > $B/srv2/f

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
exportfs -o $opts,fsid=2 127.0.0.1:$B/srv2
rpc.mountd
rpc.nfsd 4
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount nfs"; exit 1; }
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv2 $B/c || { echo "FAIL: mount nfs acl"; exit 1; }

cat > /run/ntfs3acl.py <<'PY'
import errno, os, struct, sys

B = sys.argv[1]
L, N, C = B + '/srv/', B + '/a/', B + '/c/'
SEC = 'system.ntfs_security'
EVERYONE = 'S-1-1-0'
U = 'S-1-5-21-1-2-3-1001'

def ok(d, c, *info):
    print(('PASS: ' if c else 'FAIL: ') + d)
    if not c:
        for i in info:
            print('   ', i)

# --- NT side, [MS-DTYP] 2.4 ---
def sid_b(s):
    p = s.split('-')
    a = int(p[2], 0)
    subs = [int(x) for x in p[3:]]
    return struct.pack('<BB', 1, len(subs)) + a.to_bytes(6, 'big') + \
        b''.join(struct.pack('<I', x) for x in subs)

def sid_s(b, o):
    n = b[o + 1]
    a = int.from_bytes(b[o + 2:o + 8], 'big')
    subs = struct.unpack_from('<%dI' % n, b, o + 8)
    s = 'S-1-' + (str(a) if a < 2**32 else '0x%012X' % a)
    return s + ''.join('-%d' % x for x in subs), 8 + 4 * n

def nt_ace(t, f, m, sid):
    s = sid_b(sid)
    return struct.pack('<BBHI', t, f, 8 + len(s), m) + s

def nt_acl(aces, rev=2):
    body = b''.join(aces)
    return struct.pack('<BBHHH', rev, 0, 8 + len(body), len(aces), 0) + body

def nt_sd(control, owner, group, dacl=None, sacl=None):
    parts, off, offs = [], 20, {}
    for k, v in (('s', sacl), ('d', dacl), ('o', owner and sid_b(owner)),
                 ('g', group and sid_b(group))):
        if v is None:
            offs[k] = 0
            continue
        offs[k] = off
        parts.append(v)
        off += len(v)
    if dacl is not None:
        control |= 0x4
    if sacl is not None:
        control |= 0x10
    return struct.pack('<BBHIIII', 1, 0, control | 0x8000, offs['o'],
                       offs['g'], offs['s'], offs['d']) + b''.join(parts)

def parse_acl(b, o):
    if not o:
        return None
    rev, _, size, n, _ = struct.unpack_from('<BBHHH', b, o)
    aces, p = [], o + 8
    for _ in range(n):
        t, f, sz = struct.unpack_from('<BBH', b, p)
        if t <= 2:
            m, = struct.unpack_from('<I', b, p + 4)
            aces.append((t, f, m, sid_s(b, p + 8)[0]))
        else:
            aces.append((t, f, b[p:p + sz]))
        p += sz
    return aces

def parse_sd(b):
    _, _, ctl, oo, go, so, do = struct.unpack_from('<BBHIIII', b, 0)
    return dict(control=ctl,
                owner=oo and sid_s(b, oo)[0], group=go and sid_s(b, go)[0],
                sacl=parse_acl(b, so) if ctl & 0x10 else None,
                dacl=parse_acl(b, do) if ctl & 0x4 else None)

# --- NFS side, RFC 8881 6.2.1, as the xattrs of the NFS client carry it ---
def ace(t, f, m, who):
    w = who.encode()
    return struct.pack('>4I', t, f, m, len(w)) + w + b'\0' * (-len(w) % 4)

def acl(aces):
    return struct.pack('>I', len(aces)) + b''.join(aces)

def acl41(flag, aces):
    return struct.pack('>I', flag) + acl(aces)

def dec(v, flag=False):
    o, res = 0, []
    if flag:
        res.append(struct.unpack_from('>I', v, 0)[0])
        o = 4
    n, = struct.unpack_from('>I', v, o)
    o += 4
    for _ in range(n):
        t, f, m, l = struct.unpack_from('>4I', v, o)
        o += 16
        res.append((t, f, m, v[o:o + l].decode()))
        o += (l + 3) & ~3
    return res

def rd(path, name):
    try:
        return os.getxattr(path, name)
    except OSError as e:
        return e

def wr(path, name, v):
    try:
        os.setxattr(path, name, v)
        return 0
    except OSError as e:
        return e.errno

def new(name, sd=None):
    open(L + name, 'w').close()
    if sd is not None:
        os.setxattr(L + name, SEC, sd)

ACL, DACL, SACL = 'system.nfs4_acl', 'system.nfs4_dacl', 'system.nfs4_sacl'

# 1. What mkntfs and ntfs3 give a new file reads over NFS as its DACL.
new('f')
sd = parse_sd(os.getxattr(L + 'f', SEC))
print('mkntfs sd', sd)
want = []
for a in sd['dacl'] or []:
    if a[0] > 1:
        continue
    t, f, m, s = a
    who = 'EVERYONE@' if s == EVERYONE else 'OWNER@' if s == sd['owner'] \
        else 'GROUP@' if s == sd['group'] else s
    for g, x in ((0x80000000, 0x120089), (0x40000000, 0x120116),
                 (0x20000000, 0x1200a0), (0x10000000, 0x1f01ff)):
        if m & g:
            m |= x
    fl = (f & 0x0f) | (0x10 if f & 0x40 else 0) | (0x20 if f & 0x80 else 0)
    want.append((t, fl, m & 0x1f01ff, who))
got = rd(N + 'f', ACL)
ok('the DACL mkntfs left reads over NFS', not isinstance(got, OSError) and
   dec(got) == want, got, want)

# 2. Set over NFS; the SD keeps owner and group, and the mode stays.
mode = os.stat(L + 'f').st_mode
v = acl([ace(0, 0, 0x1f01ff, 'OWNER@'), ace(1, 3, 2, U),
         ace(0, 0, 0x120089, 'EVERYONE@')])
ok('acl set over NFS', wr(N + 'f', ACL, v) == 0)
ok('acl reads back over NFS', rd(N + 'f', ACL) == v, rd(N + 'f', ACL))
sd2 = parse_sd(os.getxattr(L + 'f', SEC))
ok('the SD has the ACEs', sd2['dacl'] == [(0, 0, 0x1f01ff, sd['owner']),
   (1, 3, 2, U), (0, 0, 0x120089, EVERYONE)], sd2)
ok('owner and group kept', (sd2['owner'], sd2['group']) ==
   (sd['owner'], sd['group']), sd2)
ok('mode unchanged', os.stat(L + 'f').st_mode == mode)
saved = os.getxattr(L + 'f', SEC)

# 3. dacl of NFSv4.1: the flag is the Control, INHERITED is 0x10 there.
new('g')
v = acl41(3, [ace(0, 0x80 | 2, 7, U), ace(1, 0, 2, 'EVERYONE@')])
ok('dacl set over NFS', wr(N + 'g', DACL, v) == 0)
ok('dacl reads back', rd(N + 'g', DACL) == v, rd(N + 'g', DACL))
sd3 = parse_sd(os.getxattr(L + 'g', SEC))
ok('AUTO_INHERIT and PROTECTED are DI and PD',
   sd3['control'] & 0x1404 == 0x1404, hex(sd3['control']))
ok('INHERITED_ACE is 0x10 on disk', sd3['dacl'][0][:2] == (0, 0x12), sd3)
ok('the acl attribute has no INHERITED',
   dec(rd(N + 'g', ACL))[0][1] == 2, rd(N + 'g', ACL))

# 4. sacl: audit flags move, and the DACL stays.
v = acl41(0, [ace(2, 0x10 | 0x20, 7, U)])
ok('sacl set over NFS', wr(N + 'g', SACL, v) == 0)
ok('sacl reads back', rd(N + 'g', SACL) == v, rd(N + 'g', SACL))
sd4 = parse_sd(os.getxattr(L + 'g', SEC))
ok('SUCCESSFUL and FAILED are 0x40 and 0x80 on disk',
   sd4['sacl'] == [(2, 0xc0, 7, U)], sd4)
ok('the DACL is kept by a sacl', sd4['dacl'] == sd3['dacl'], sd4)
ok('ALARM refused', wr(N + 'g', SACL, acl41(0, [ace(3, 0, 7, U)])) != 0)

# 5. ACEs NFSv4 cannot show are not shown, and are kept.
obj = struct.pack('<BBHII', 5, 0, 12 + 12, 0x100, 0) + sid_b(EVERYONE)
label = nt_ace(0x11, 0, 1, 'S-1-16-8192')
new('p', nt_sd(0, 'S-1-5-32-544', 'S-1-5-32-545',
               dacl=nt_acl([nt_ace(0, 0, 0x1f01ff, EVERYONE), obj], 4),
               sacl=nt_acl([label])))
ok('object ACE not shown', dec(rd(N + 'p', ACL)) ==
   [(0, 0, 0x1f01ff, 'EVERYONE@')], rd(N + 'p', ACL))
ok('label not shown in the sacl', dec(rd(N + 'p', SACL), True) == [0],
   rd(N + 'p', SACL))
ok('acl set with an object ACE there',
   wr(N + 'p', ACL, acl([ace(1, 0, 2, 'GROUP@')])) == 0)
sd5 = parse_sd(os.getxattr(L + 'p', SEC))
ok('object ACE kept after the new ones',
   sd5['dacl'] == [(1, 0, 2, 'S-1-5-32-545'), (5, 0, obj)], sd5)
ok('sacl set with a label there',
   wr(N + 'p', SACL, acl41(0, [ace(2, 0x10, 1, 'OWNER@')])) == 0)
sd5 = parse_sd(os.getxattr(L + 'p', SEC))
ok('label kept', sd5['sacl'] == [(2, 0x40, 1, 'S-1-5-32-544'),
   (0x11, 0, label)], sd5)

# 6. Generic rights read as what they mean for a file; flags past 0x08.
new('q', nt_sd(0, 'S-1-5-32-544', None, dacl=nt_acl([
    nt_ace(0, 0x0b, 0xa0000000, EVERYONE),
    nt_ace(0, 0x0b | 0x20, 0x10000000 | 0x01000000, 'S-1-3-0')])))
ok('GR|GX and GA expanded, AS and 0x20 dropped', dec(rd(N + 'q', ACL)) ==
   [(0, 0x0b, 0x1200a9, 'EVERYONE@'), (0, 0x0b, 0x1f01ff, 'S-1-3-0')],
   rd(N + 'q', ACL))
ok('OWNER@ with an owner SID only; GROUP@ refused without a group SID',
   wr(N + 'q', ACL, acl([ace(0, 0, 1, 'GROUP@')])) == errno.EINVAL)

# 7. No DACL is everyone allowed all; an empty one is nobody.
new('n', nt_sd(0, 'S-1-5-32-544', None))
ok('null DACL', dec(rd(N + 'n', ACL)) == [(0, 0, 0x1f01ff, 'EVERYONE@')],
   rd(N + 'n', ACL))
new('e', nt_sd(0, 'S-1-5-32-544', None, dacl=nt_acl([])))
ok('empty DACL', dec(rd(N + 'e', ACL)) == [], rd(N + 'e', ACL))

# 8. What has no SID, or is not one, is refused.
new('r')
for who in ('S-1-5-', 'S-1-5-01', 'S-1-0x000000000005-1',
            'S-1-5' + '-1' * 16, 'S-1-5-4294967296', 'S-2-5-1',
            'alice@nowhere', '1234'):
    ok('refused: ' + who, wr(N + 'r', ACL, acl([ace(0, 0, 1, who)])) != 0)
ok('accepted: a hex authority',
   wr(N + 'r', ACL, acl([ace(0, 0, 1, 'S-1-0x01000000000F-7')])) == 0)
ok('hex authority reads back', dec(rd(N + 'r', ACL)) ==
   [(0, 0, 1, 'S-1-0x01000000000F-7')], rd(N + 'r', ACL))
ok('WRITE_RETENTION refused',
   wr(N + 'r', ACL, acl([ace(0, 0, 0x200, 'EVERYONE@')])) != 0)

# 9. Malformed descriptors that system.ntfs_security lets through.
own = sid_b('S-1-5-32-544')
def raw_dacl(aces_bytes, n):
    return struct.pack('<BBHHH', 2, 0, 8 + len(aces_bytes), n, 0) + aces_bytes
bad = {
    'm1': raw_dacl(struct.pack('<BBHI', 0, 0, 8, 1), 1),    # no SID
    'm2': raw_dacl(struct.pack('<BBHI', 0, 0, 16, 1) +
                   struct.pack('<BB', 1, 200) + bytes(6), 1),  # 200 subauths
    'm4': raw_dacl(struct.pack('<BBHI', 0, 0, 0, 1), 1),    # AceSize 0
    'm5': raw_dacl(struct.pack('<BBHI', 0, 0, 16, 1) +
                   struct.pack('<BB', 2, 1) + bytes(6), 1),    # SID revision 2
}
for k, d in bad.items():
    sdb = struct.pack('<BBHIIII', 1, 0, 0x8004, 20 + len(d), 0, 0, 20) + \
        d + own
    open(L + k, 'w').close()
    e = wr(L + k, SEC, sdb)
    if e:
        print('ntfs3 refused', k, os.strerror(e))
        continue
    r = rd(N + k, ACL)
    ok('malformed %s refused on read' % k, isinstance(r, OSError), r)

# 10. The default mount with POSIX ACLs is as before.
open(B + '/srv2/g', 'w').close()
r = rd(C + 'g', ACL)
ok('acl mount: no SID in the ACL', not isinstance(r, OSError) and
   b'S-1-' not in r, r)

open(B + '/saved', 'wb').write(saved)
PY
python3 /run/ntfs3acl.py $B

umount $B/a $B/c
exportfs -ua
rpc.nfsd 0
umount $B/srv || echo "FAIL: umount"
mount -t ntfs3 -o loop,acl=0 $B/img $B/srv
python3 - $B <<'PY'
import os, sys
B = sys.argv[1]
a = os.getxattr(B + '/srv/f', 'system.ntfs_security')
print(('PASS: ' if a == open(B + '/saved', 'rb').read() else 'FAIL: ') +
      'the SD set over NFS is there after a remount')
PY
umount $B/srv $B/srv2
# Control: a new descriptor put in only through system.ntfs_security, the
# path that was there before, with nothing over NFS.
truncate -s 64M $B/img3
mkntfs -F -Q -q $B/img3 2>/dev/null
mount -t ntfs3 -o loop,acl=0 $B/img3 $B/srv
: > $B/srv/x
python3 - $B/srv/x <<'PY'
import os, struct, sys
sid = struct.pack('<BB', 1, 1) + (5).to_bytes(6, 'big') + struct.pack('<I', 18)
ace = struct.pack('<BBHI', 0, 0, 8 + len(sid), 0x1f01ff) + sid
acl = struct.pack('<BBHHH', 2, 0, 8 + len(ace), 1, 0) + ace
sd = struct.pack('<BBHIIII', 1, 0, 0x8004, 20 + len(acl), 0, 0, 20) + acl + sid
os.setxattr(sys.argv[1], 'system.ntfs_security', sd)
PY
umount $B/srv
if command -v ntfssecaudit >/dev/null; then
	if ntfssecaudit -a $B/img3 >$B/audit3 2>&1; then
		echo "control: ntfssecaudit clean after system.ntfs_security alone"
	else
		echo "control: ntfssecaudit errors after system.ntfs_security alone"
		grep -A12 'not present' $B/audit3
	fi
fi
if command -v ntfssecaudit >/dev/null; then
	if ntfssecaudit -a $B/img >$B/audit 2>&1; then
		echo "PASS: ntfssecaudit"
	else
		echo "FAIL: ntfssecaudit"
	fi
	grep -B2 -A12 'not present' $B/audit
fi
if dmesg | grep -v 'Speculative Return Stack' | grep -E 'BUG:|KASAN|WARNING:|Call Trace'; then
	echo "FAIL: kernel complained"
	dmesg | tail -80
else
	echo "PASS: dmesg clean"
fi
