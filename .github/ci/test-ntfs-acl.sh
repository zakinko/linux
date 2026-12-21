#!/bin/sh
# NFSv4 ACLs of fs/ntfs exported by nfsd, read and set over NFSv4.2.
# $1 holds ntfs.img from prep-ntfs.py and ntsd.py.
set -u
uname -r
T=$1
G=$(dirname "$0")
B=/run/ntfsacl
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/n $B/c $B/v
dmesg -C
# -i: /sbin/mount.ntfs is ntfs-3g, which would take the mount over FUSE.
L=$(losetup -f --show $T/ntfs.img)
mount -i -t ntfs -o nfs4acl $L $B/n || { echo "FAIL: mount ntfs"; exit 1; }
grep " $B/n " /proc/mounts
grep -q " $B/n ntfs .*nfs4acl" /proc/mounts || { echo "FAIL: not the kernel ntfs with nfs4acl"; exit 1; }

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/n
rpc.mountd
rpc.nfsd 4
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/n $B/c || { echo "FAIL: mount nfs"; exit 1; }
python3 -I $G/ntfs-acl-check.py nfs $B/c $B/n
umount $B/c
rpc.nfsd 0
exportfs -ua
umount $B/n || { echo "FAIL: umount ntfs"; exit 1; }
losetup -d $L

# What was written must be a descriptor ntfs-3g accepts and reads back.
ntfs-3g $T/ntfs.img $B/v || { echo "FAIL: ntfs-3g mount"; exit 1; }
python3 -I $G/ntfs-acl-check.py ntfs3g $B/v $T/ntfs.img
umount $B/v

dmesg | grep -E 'Corrupt security descriptor' | sed 's/^/LOG: /'
if dmesg | grep -E 'BUG:|KASAN|WARNING:|Oops|general protection'; then
    echo "FAIL: kernel complained"
else
    echo "PASS: no kernel complaint"
fi
