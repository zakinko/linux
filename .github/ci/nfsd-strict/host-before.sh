#!/bin/sh
# The runner's own kernel and the distribution's nfs-utils: the
# behaviour before the change.  P names the probe binary.
set -u
uname -r
B=/run/nfst; export B P
mkdir -p $B/srv; mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo "$B/srv 127.0.0.1(rw,sync,no_root_squash,no_subtree_check,fsid=1)" > /etc/exports
systemctl restart nfs-kernel-server
exportfs -v
sh "$(dirname "$0")/probe.sh" before
systemctl stop nfs-kernel-server
umount $B/srv
