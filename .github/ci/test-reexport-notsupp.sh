#!/bin/sh
# NFSv4.2 re-export of an f2fs mounted nouser_xattr.  The origin nfsd answers
# SETXATTR and GETXATTR of user.* with NFS4ERR_NOTSUPP; the re-exporting
# server's NFS client turns that into -ENOTSUPP, which then has to reach its
# own client as NFS4ERR_NOTSUPP, not NFS4ERR_IO with a WARN.
set -u
uname -r
B=/run/nfst
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir $B/srv $B/a $B/b
truncate -s 256M $B/f2fs.img
mkfs.f2fs -q $B/f2fs.img || { echo "FAIL: mkfs.f2fs"; exit 1; }
mount -o loop,nouser_xattr $B/f2fs.img $B/srv || { echo "FAIL: mount f2fs"; exit 1; }
chmod 0777 $B/srv
: > $B/srv/f
echo "--- local setfattr on the f2fs itself"
setfattr -n user.x -v 1 $B/srv/f; echo "rc=$?"

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
rpc.nfsd 4
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/srv $B/a || { echo "FAIL: mount a"; exit 1; }
exportfs -o $opts,fsid=2 127.0.0.1:$B/a
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/a $B/b || { echo "FAIL: mount b"; exit 1; }
dmesg -C

echo "--- a (direct): setfattr"
setfattr -n user.x -v 1 $B/a/f 2> $B/err.a; echo "rc=$?"; cat $B/err.a
echo "--- b (re-export): setfattr"
setfattr -n user.x -v 1 $B/b/f 2> $B/err.b; echo "rc=$?"; cat $B/err.b
echo "--- b (re-export): getfattr"
getfattr -n user.x $B/b/f 2> $B/err.g; echo "rc=$?"; cat $B/err.g
echo "--- dmesg"
dmesg | grep -v 'NFSD: Using\|NFSD: starting\|NFSD: Unable' | tail -40

grep -q 'Operation not supported' $B/err.a &&
	echo "PASS: direct setfattr is EOPNOTSUPP" ||
	echo "FAIL: direct setfattr is not EOPNOTSUPP"
grep -q 'Operation not supported' $B/err.b &&
	echo "PASS: re-exported setfattr is EOPNOTSUPP" ||
	echo "FAIL: re-exported setfattr is not EOPNOTSUPP"
grep -q 'Operation not supported' $B/err.g &&
	echo "PASS: re-exported getfattr is EOPNOTSUPP" ||
	echo "FAIL: re-exported getfattr is not EOPNOTSUPP"
if dmesg | grep -q 'non-standard errno'; then
	echo "FAIL: nfsd warned of a non-standard errno"
else
	echo "PASS: no non-standard errno"
fi
if dmesg | grep -qE 'BUG:|KASAN|WARNING:'; then
	echo "FAIL: kernel complaint"
else
	echo "PASS: no kernel complaint"
fi
