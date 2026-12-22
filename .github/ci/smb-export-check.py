import errno, os, struct, subprocess, sys, time

C, SH, SM, SCONF, VER, SRV = sys.argv[1:7]
V4 = VER != '3'

def ok(d, c, extra=''):
    print(('PASS: ' if c else 'FAIL: ') + '%s v%s %s' % (SRV, VER, d) +
          (('  ' + str(extra)) if extra and not c else ''))

def drop():
    os.sync()
    with open('/proc/sys/vm/drop_caches', 'w') as f:
        f.write('3')

def err(fn):
    try:
        fn()
    except OSError as e:
        return e.errno
    return 0

def wr(p, b):
    with open(p, 'wb') as f:
        f.write(b)

def rd(p):
    with open(p, 'rb') as f:
        return f.read()

def tag(n):
    return 'v%s-%s' % (VER.replace('.', ''), n)

# Basic operations through the whole stack.
d = C + '/' + tag('basic')
os.mkdir(d)
wr(d + '/a', b'hello')
ok('write over NFS reads back from the SMB mount and from the share',
   rd(SM + '/' + tag('basic') + '/a') == b'hello' and
   rd(SH + '/' + tag('basic') + '/a') == b'hello')
os.mkdir(d + '/sub')
wr(d + '/sub/f', b'x' * 100000)
ok('readdir', sorted(os.listdir(d)) == ['a', 'sub'], os.listdir(d))
os.rename(d + '/sub/f', d + '/g')
ok('rename across directories',
   os.listdir(d + '/sub') == [] and rd(d + '/g') == b'x' * 100000)
os.link(d + '/g', d + '/h')
ok('hard link', os.stat(d + '/h').st_ino == os.stat(d + '/g').st_ino)
os.symlink('g', d + '/sl')
ok('symlink', os.readlink(d + '/sl') == 'g')
os.truncate(d + '/g', 10)
ok('truncate', os.stat(d + '/g').st_size == 10)
os.unlink(d + '/h')
os.rmdir(d + '/sub')
ok('unlink and rmdir', sorted(os.listdir(d)) == ['a', 'g', 'sl'], os.listdir(d))
if VER == '4.2':
    e = err(lambda: os.setxattr(d + '/a', 'user.k', b'v1'))
    ok('user xattr set', e == 0, os.strerror(e) if e else '')
    if not e:
        ok('user xattr reads back over NFS and SMB',
           os.getxattr(d + '/a', 'user.k') == b'v1' and
           os.getxattr(SM + '/' + tag('basic') + '/a', 'user.k') == b'v1')

# A short path: the handle carries it, and resolves after the server
# side forgot the inode.
d = C + '/' + tag('p') + '/q'
os.makedirs(d)
wr(d + '/f', b'1')
fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
drop()
ok('short path: directory handle resolves after drop_caches (path walk)',
   err(lambda: os.listdir(fd)) == 0)
ok('short path: create through the old handle',
   err(lambda: os.close(os.open('n', os.O_CREAT | os.O_WRONLY, 0o644,
                                dir_fd=fd))) == 0)
os.close(fd)

# A path too long for the handle: only the number, which expires with the
# inode.  NFSv4 reports FHEXPIRED, which the client turns into ESTALE and
# recovers by name; NFSv3 sees ESTALE.
long = tag('L') + '/' + 'l' * 60 + '/' + 'm' * 60
d = C + '/' + long
os.makedirs(d)
wr(d + '/f', b'2')
fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
ok('long path: handle resolves while cached', err(lambda: os.listdir(fd)) == 0)
drop()
# cifs may keep the directory cached (a directory lease holds it), and then
# the number alone still finds it; otherwise it must be ESTALE, never EIO.
e = err(lambda: os.listdir(fd))
ok('long path: old handle after drop_caches resolves or is ESTALE',
   e in (0, errno.ESTALE), os.strerror(e) if e else 'success')
print('INFO: %s v%s long path after drop_caches: %s' %
      (SRV, VER, os.strerror(e) if e else 'still cached'))
ok('long path: lookup by name recovers', rd(d + '/f') == b'2')
# Renamed on the server: the cached inode no longer has that name, and
# there is no path to walk.
os.rename(SH + '/' + long, SH + '/' + long + 'x')
drop()
e = err(lambda: os.listdir(fd))
ok('long path renamed on the server: old handle is ESTALE', e == errno.ESTALE,
   os.strerror(e) if e else 'success')
ok('long path renamed on the server: new name works',
   rd(d + 'x/f') == b'2')
os.close(fd)

# An open file renamed behind nfsd's back stays usable: the open keeps the
# inode, and the handle is found in the inode cache (FH4_NOEXPIRE_WITH_OPEN).
wr(C + '/' + tag('r1'), b'open')
with open(C + '/' + tag('r1'), 'rb') as f:
    os.rename(SH + '/' + tag('r1'), SH + '/' + tag('r2'))
    drop()
    e = err(lambda: os.pread(f.fileno(), 4, 0))
    if V4:
        ok('open file renamed on the server and dropped still reads', e == 0,
           os.strerror(e) if e else '')
    else:
        # NFSv3 has no OPEN: nothing keeps the file open on the server.
        print('INFO: %s v3 renamed file read after drop: %s' %
              (SRV, os.strerror(e) if e else 'ok'))
ok('renamed file is found by its new name', rd(C + '/' + tag('r2')) == b'open')

# A directory renamed behind nfsd's back: the handle names a path that is
# gone, and must not resolve.
d = C + '/' + tag('t1')
os.mkdir(d)
wr(d + '/f', b't')
fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
os.rename(SH + '/' + tag('t1'), SH + '/' + tag('t2'))
drop()
e = err(lambda: os.listdir(fd))
ok('directory renamed on the server: old handle is ESTALE', e == errno.ESTALE,
   os.strerror(e) if e else 'success')
ok('directory renamed on the server: new name works',
   os.listdir(C + '/' + tag('t2')) == ['f'])
os.close(fd)

# Another file at the same path: the number differs, so the handle must not
# resolve to it.
p = C + '/' + tag('u')
wr(p, b'old')
fd = os.open(p, os.O_PATH)
os.unlink(SH + '/' + tag('u'))
wr(SH + '/' + tag('u'), b'new file')
drop()
e = err(lambda: os.fstat(fd))
# While the old file is still open on the SMB side (nfsd's file cache can
# hold it), it still exists, and the handle may keep naming it.  What must
# not happen is the handle resolving to the new file.
sz = None if e else os.fstat(fd).st_size
ok('replaced file: old handle is ESTALE or the old file, never the new one',
   e == errno.ESTALE or sz == 3,
   os.strerror(e) if e else 'resolved: size %d' % sz)
if sz == 3:
    print('INFO: %s v%s replaced file: old handle still names the old file'
          % (SRV, VER))
os.close(fd)

# Handles made up from the SMB mount's own, through open_by_handle_at()
# there: what nfsd would be given by a client.  Once per server.
if VER == '4.2':
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)

    def n2h(path):
        buf = ctypes.create_string_buffer(8 + 128)
        struct.pack_into('I', buf, 0, 128)
        mid = ctypes.c_int()
        if libc.name_to_handle_at(-100, path.encode(), buf,
                                  ctypes.byref(mid), 0):
            raise OSError(ctypes.get_errno(), 'name_to_handle_at')
        n, t = struct.unpack_from('Ii', buf, 0)
        return t, buf.raw[8:8 + n]

    # O_PATH: only the decoding, as nfsd does it; an open would need a new
    # SMB open by name.
    def h2fd(t, fh):
        mfd = os.open(SM, os.O_RDONLY | os.O_DIRECTORY)
        buf = ctypes.create_string_buffer(struct.pack('Ii', len(fh), t) + fh)
        fd = libc.open_by_handle_at(mfd, buf, os.O_PATH)
        e = ctypes.get_errno()
        os.close(mfd)
        if fd < 0:
            raise OSError(e, os.strerror(e))
        return fd

    def h2(t, fh):
        def f():
            os.close(h2fd(t, fh))
        return err(f)

    # An open file whose name went away while it was open: unlinked on
    # the SMB mount, which unhashes the dentry the open file holds (the
    # server deletes it on close).  The handle must still find it.
    p = SM + '/' + tag('ho')
    wr(p, b'open')
    with open(p, 'rb') as f:
        t, fh = n2h(p)
        e0 = err(lambda: os.unlink(p))
        print('INFO: %s open file unlinked: %s' %
              (SRV, os.strerror(e0) if e0 else 'ok'))
        drop()
        e = h2(t, fh)
        ok('open file whose name went away: handle still resolves', e == 0,
           os.strerror(e) if e else '')

    # The same through NFS: a file open over NFS, unlinked on the SMB mount
    # behind nfsd's back, still reads through the open.
    p = C + '/' + tag('hn')
    wr(p, b'nfs open')
    with open(p, 'rb') as f:
        os.unlink(SM + '/' + tag('hn'))
        drop()
        e = err(lambda: os.pread(f.fileno(), 8, 0))
        ok('file open over NFS and unlinked on the SMB mount still reads',
           e == 0, os.strerror(e) if e else '')

# The SMB server stops for a while: a handle of a cached file must not
# turn stale, but wait for it (NFS4ERR_DELAY) and work once it is back.
if VER == '4.2' and SRV == 'samba':
    import threading
    # Made on the share, so that nothing holds it open or leased.
    wr(SH + '/' + tag('down'), b'd')
    p = C + '/' + tag('down')
    fd = os.open(p, os.O_PATH)
    os.fstat(fd)
    subprocess.run(['pkill', '-x', 'smbd'])
    time.sleep(1)
    res = {}
    th = threading.Thread(target=lambda: res.update(e=err(lambda: os.fstat(fd))))
    th.start()
    e0 = err(lambda: os.stat(SM + '/' + tag('down')))
    print('INFO: samba stopped: stat on the SMB mount gives %s' %
          (os.strerror(e0) if e0 else 'success'))
    th.join(20)
    early = res.get('e')
    subprocess.run(['smbd'] + SCONF.split() + ['-D'])
    th.join(240)
    e = res.get('e', -1)
    ok('server stopped: NFS waits instead of ESTALE, then works',
       early is None and e == 0,
       'during the outage: %s, after: %s' % (early, e))
    os.close(fd)

if not V4:
    sys.exit(0)

# ACLs: what NFS shows is the descriptor Samba holds, as smbcacls shows it.
def ace(t, f, m, who):
    w = who.encode()
    return struct.pack('>4I', t, f, m, len(w)) + w + b'\0' * (-len(w) % 4)

def parse_dacl(b):
    flag, n = struct.unpack('>2I', b[:8])
    b = b[8:]
    out = []
    for _ in range(n):
        t, f, m, l = struct.unpack('>4I', b[:16])
        out.append((t, f, m, b[16:16 + l].decode()))
        b = b[16 + l + (-l % 4):]
    return flag, out

GEN = {0x80000000: 0x120089, 0x40000000: 0x120116, 0x20000000: 0x1200a0,
       0x10000000: 0x1f01ff}
NT2NFS_FLAG = {0x1: 0x1, 0x2: 0x2, 0x4: 0x4, 0x8: 0x8, 0x10: 0x80}

def nt_to_nfs(m):
    # Generic rights expanded; FILE_READ_EA/WRITE_EA shown as the draft-06
    # READ_EXT_ATTRS/WRITE_EXT_ATTRS (smb_nfs4acl.c).
    for g, v in GEN.items():
        if m & g:
            m = (m & ~g) | v
    ext = (0x200000 if m & 0x8 else 0) | (0x400000 if m & 0x10 else 0)
    return (m & ~0x18) | ext

def wire(m):
    # What nfsd of this stage puts on the wire: RFC 8881 bits only.
    return m & (0x1f01ff | 0x600)

def smbcacls(rel):
    r = subprocess.run(['smbcacls'] + SCONF.split() + ['-m', 'SMB3'] +
                       ['//127.0.0.1/share', rel, '-U', 'root%pw',
                        '--numeric'], capture_output=True, text=True)
    aces = []
    for line in r.stdout.splitlines():
        if not line.startswith('ACL:'):
            continue
        sid, rest = line[4:].rsplit(':', 1)
        t, f, m = rest.split('/')
        t = {'ALLOWED': 0, 'DENIED': 1}.get(t, None)
        if t is None:
            t = int(rest.split('/')[0], 0)
        f, m = int(f, 16), int(m, 16)
        nf = 0
        for k, v in NT2NFS_FLAG.items():
            if f & k:
                nf |= v
        aces.append((t, nf, m, 'EVERYONE@' if sid == 'S-1-1-0' else sid))
    return aces, r.stdout + r.stderr

rel = tag('acl')
wr(C + '/' + rel, b'a')
e = err(lambda: os.getxattr(C + '/' + rel, 'system.nfs4_dacl'))
ok('dacl readable over NFS', e == 0, os.strerror(e) if e else '')
if e == 0:
    _, got = parse_dacl(os.getxattr(C + '/' + rel, 'system.nfs4_dacl'))
    nt, raw = smbcacls(rel)
    want = [(t, f, wire(nt_to_nfs(m)), w) for t, f, m, w in nt]
    ok('dacl over NFS is the DACL smbcacls shows, EA rights remapped',
       got == want,
       '%r != %r\n%s' % (got, want, raw))

    d = rel + 'd'
    os.mkdir(C + '/' + d)
    # EXT_ATTRS for the EA rights; READ_NAMED_ATTRS (0x8) on the last
    # entry has no right of its own in a descriptor and is dropped.
    new = [ace(1, 0, 0x2, 'S-1-5-21-1-2-3-1002'),
           ace(0, 0x3, 0x1f01e7 | 0x600000, 'S-1-22-1-0'),
           ace(0, 0x3, 0x1200a1 | 0x200000 | 0x8, 'EVERYONE@')]
    v = struct.pack('>2I', 0, len(new)) + b''.join(new)
    e = err(lambda: os.setxattr(C + '/' + d, 'system.nfs4_dacl', v))
    ok('dacl set over NFS', e == 0, os.strerror(e) if e else '')
    want = [(1, 0, 0x2, 'S-1-5-21-1-2-3-1002'),
            (0, 0x3, 0x1f01ff, 'S-1-22-1-0'),
            (0, 0x3, 0x1200a9, 'EVERYONE@')]
    got, raw = smbcacls(d)
    ok('dacl set over NFS is what Samba holds, EXT_ATTRS as the EA rights',
       got == want, '%r\n%s' % (got, raw))
    _, got = parse_dacl(os.getxattr(C + '/' + d, 'system.nfs4_dacl'))
    want = [(t, f, wire(nt_to_nfs(m)), w) for t, f, m, w in want]
    ok('dacl set over NFS reads back over NFS', got == want, got)
    wr(C + '/' + d + '/child', b'c')
    nt, raw = smbcacls(d + '/child')
    ok('a file created over NFS inherits the ACEs',
       [(t, m, w) for t, f, m, w in nt] ==
       [(0, 0x1f01ff, 'S-1-22-1-0'), (0, 0x1200a9, 'EVERYONE@')],
       '%r\n%s' % (nt, raw))
    _, got = parse_dacl(os.getxattr(C + '/' + d + '/child', 'system.nfs4_dacl'))
    ok('inherited ACEs over NFS are what the server holds',
       got == [(t, f, wire(nt_to_nfs(m)), w) for t, f, m, w in nt], got)
    # Only the owner (the mount's uid=1000, which every SID without a
    # mapping falls back to) or root may read or change the ACL: nfsd
    # acts with the client's ids, the server sees the mount's.
    def as_uid(uid, fn):
        pid = os.fork()
        if pid == 0:
            os.setgroups([])
            os.setgid(uid)
            os.setuid(uid)
            os._exit(err(fn))
        return os.waitpid(pid, 0)[1] >> 8
    f = C + '/' + rel
    cur = os.getxattr(f, 'system.nfs4_dacl')
    print('INFO: %s owner of the file over NFS: %d' % (SRV, os.stat(f).st_uid))
    # The NFS client keeps one cached ACL per inode, whoever read it, so
    # read a file nobody has read over NFS yet, the non-owner first.
    wr(SM + '/' + tag('aclr'), b'r')
    fr = C + '/' + tag('aclr')
    e = as_uid(1001, lambda: os.getxattr(fr, 'system.nfs4_dacl'))
    ok('dacl read by a user who is not the owner is refused',
       e in (errno.EPERM, errno.EACCES), os.strerror(e) if e else 'success')
    e = as_uid(1000, lambda: os.getxattr(fr, 'system.nfs4_dacl'))
    ok('dacl read by the owner', e == 0, os.strerror(e) if e else '')
    e = as_uid(1001, lambda: os.setxattr(f, 'system.nfs4_dacl', cur))
    ok('dacl set by a user who is not the owner is refused',
       e in (errno.EPERM, errno.EACCES), os.strerror(e) if e else 'success')
    e = as_uid(1000, lambda: os.setxattr(f, 'system.nfs4_dacl', cur))
    ok('dacl set by the owner', e == 0, os.strerror(e) if e else '')
    print('INFO: %s inherited ACE flags on the server: %r' %
          (SRV, [f for t, f, m, w in nt]))

# Last: without the check it calls a NULL ->lookup and kills this process.
if VER == '4.2':
    # A path through a regular file: "file/x", with a number nothing has.
    wr(SM + '/' + tag('hf'), b'f')
    t, fh = n2h(SM + '/' + tag('hf'))
    path = (tag('hf') + '/x').encode()
    path += b'\0' * (-len(path) % 4)
    bad = struct.pack('<4I', 0xfffffff1, 0xfffffff2, 1, 2) + path
    e = h2(t, bad)
    ok('handle with a path through a regular file is ESTALE',
       e == errno.ESTALE, os.strerror(e) if e else 'success')
