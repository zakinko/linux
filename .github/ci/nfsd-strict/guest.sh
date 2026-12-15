#!/bin/sh
# In the vng guest on the patched kernel, with the patched nfs-utils
# from /usr/local: no_owner_override off, then on.
set -u
uname -r
B=/run/nfst; export B
P=$(pwd)/probe; export P
mkdir -p $B; mount -t tmpfs tmpfs $B
mkdir $B/srv; mount -t tmpfs -o mode=0777 tmpfs $B/srv
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
ls -l /sbin/mount.nfs
echo "export_features: $(cat /proc/fs/nfsd/export_features)"
opts=rw,sync,no_root_squash,no_subtree_check
X=/usr/local/sbin
$X/exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
$X/exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
$X/rpc.mountd
rpc.nfsd 4; echo "nfsd threads: $(cat /proc/fs/nfsd/threads) versions: $(cat /proc/fs/nfsd/versions)"
V4ROOT=1; export V4ROOT
$X/exportfs -v
sh ./probe.sh off
$X/exportfs -u 127.0.0.1:$B/srv
$X/exportfs -o $opts,fsid=1,no_owner_override 127.0.0.1:$B/srv
$X/exportfs -v
grep -h owner /proc/fs/nfsd/exports
sh ./probe.sh on
