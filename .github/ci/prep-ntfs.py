# Run as root on the runner: make the NTFS image the guest test reads.
# Descriptors are written through ntfs-3g, so they land in $Secure, then
# some are corrupted in the image.
import os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ntsd import *

T = sys.argv[1]
img, mnt = T + '/ntfs.img', T + '/n3g'
subprocess.run(['truncate', '-s', '64M', img], check=True)
subprocess.run(['mkntfs', '-F', '-Q', '-L', 't', img], check=True,
               stdout=subprocess.DEVNULL)
os.makedirs(mnt, exist_ok=True)
subprocess.run(['ntfs-3g', img, mnt], check=True)
U = 'S-1-5-21-1-2-3-'
EVERY, ADM, CO = 'S-1-1-0', 'S-1-5-32-544', 'S-1-3-0'
GA = 0x10000000
sds = {
    # the read test
    'f1': sd(U + '1001', U + '513', acl([
        ace(1, 0, 0x2, U + '1002'),
        ace(0, 0, 0x1200a9, EVERY),
        ace(0, 0x10, GA, ADM)]), control=DI | PD),
    # set through NFS
    'f2': sd(U + '1001', U + '513', acl([ace(0, 0, 0x1f01ff, EVERY)])),
    # SACL with a label ACE, which must survive a set of the sacl
    'f3': sd(U + '1001', U + '513', acl([ace(0, 0, 0x1f01ff, EVERY)]),
             acl([ace(2, 0x40, 0x1, EVERY), ace(0x11, 0, 0x1, 'S-1-16-4096')])),
    # a mask bit NFSv4 has no name for (bit 9)
    'f4': sd(U + '1001', U + '513', acl([ace(0, 0, 0x200 | 0x1, EVERY)])),
    # inheritable entries on a directory
    'd1': sd(U + '1001', U + '513', acl([
        ace(0, 0x0b, GA, CO),
        ace(0, 0x03, 0x1200a9, EVERY)])),
}
# Corrupted below; each owner SID is a marker to find the descriptor by.
for i in range(1, 6):
    sds['c%d' % i] = sd('S-1-5-21-9-9-9-%d' % (900 + i), U + '513',
                        acl([ace(0, 0, 0x1, U + '1002')]))
for name, v in sds.items():
    p = mnt + '/' + name
    if name.startswith('d'):
        os.mkdir(p)
    else:
        open(p, 'w').close()
    try:
        os.setxattr(p, 'system.ntfs_acl', v)
    except OSError as e:
        print(name, 'ntfs-3g refused the descriptor:', e, v.hex())
        continue
    try:
        got = os.getxattr(p, 'system.ntfs_acl')
    except OSError as e:
        print(name, 'ntfs-3g stored but cannot read it back:', e, v.hex())
        continue
    print(name, 'stored' if got == v else 'stored differently: ' + got.hex())
subprocess.run(['umount', mnt], check=True)

data = bytearray(open(img, 'rb').read())
for i in range(1, 6):
    marker = sid('S-1-5-21-9-9-9-%d' % (900 + i))
    pos = []
    j = data.find(marker)
    while j >= 0:
        pos.append(j)
        j = data.find(marker, j + 1)
    print('c%d copies' % i, len(pos))
    for p in pos:
        s = p - 20                      # start of the descriptor
        do = int.from_bytes(data[s + 16:s + 20], 'little')
        if i == 1:      # the ACE SID claims 15 sub-authorities
            data[s + do + 8 + 8 + 1] = 15
        elif i == 2:    # AceCount far beyond AclSize
            data[s + do + 4:s + do + 6] = (0x7fff).to_bytes(2, 'little')
        elif i == 3:    # owner offset outside the descriptor
            data[s + 4:s + 8] = (0xfffffff0).to_bytes(4, 'little')
        elif i == 4:    # $SDS header length no longer matches $SII
            data[s - 4:s] = (int.from_bytes(data[s - 4:s], 'little') + 8).to_bytes(4, 'little')
        elif i == 5:    # AclSize beyond the descriptor
            data[s + do + 2:s + do + 4] = (0xffff).to_bytes(2, 'little')
open(img, 'wb').write(data)
