#!/bin/sh
# nfsd on tmpfs, then the VERIFY tests of st_verify_word2.py.
set -u
uname -r
B=/run/vw2
mkdir -p $B && mount -t tmpfs tmpfs $B && mkdir $B/srv && chmod 777 $B/srv
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$B
exportfs -o $opts,fsid=1 127.0.0.1:$B/srv
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
rpc.nfsd 8
sleep 15
cd $PWD/.pynfs/nfs4.1
./testserver.py 127.0.0.1:/srv --maketree -v verifyword2 2>&1
echo "rc $?"
