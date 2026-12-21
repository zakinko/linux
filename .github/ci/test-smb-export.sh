#!/bin/sh
# An SMB mount exported by nfsd and mounted back over NFSv4.2: Samba on
# tmpfs and ksmbd, cifs with serverino and cifsacl, nfsd, the NFS client.
set -u
uname -r
# $1 holds ksmbd-root, the unpacked ksmbd-tools.
PATH=$PATH:$1/ksmbd-root/usr/sbin:$1/ksmbd-root/sbin
G=$(dirname "$0")
B=/run/smbx
mkdir -p $B
mount -t tmpfs tmpfs $B
mkdir -p $B/share $B/kshare $B/ksmbd $B/samba/private $B/samba/lock $B/samba/state $B/samba/cache \
    $B/samba/pid $B/samba/ncalrpc $B/s $B/c
# The KUnit suite the workflow builds in ran at boot.
if dmesg | grep -q 'not ok .* smb_nfs4acl_ci'; then
    dmesg | sed -n '/smb_nfs4acl_ci/,/ok .* smb_nfs4acl_ci/p' | head -60
    echo "FAIL: kunit smb_nfs4acl_ci"
elif dmesg | grep -q 'ok .* smb_nfs4acl_ci'; then
    echo "PASS: kunit smb_nfs4acl_ci"
else
    echo "FAIL: kunit smb_nfs4acl_ci did not run"
fi
dmesg -C
cat > $B/samba/smb.conf <<CONF
[global]
	server role = standalone server
	security = user
	passdb backend = tdbsam:$B/samba/private/passdb.tdb
	private dir = $B/samba/private
	lock directory = $B/samba/lock
	state directory = $B/samba/state
	cache directory = $B/samba/cache
	pid directory = $B/samba/pid
	ncalrpc dir = $B/samba/ncalrpc
	log file = $B/samba/log
	log level = 3
	interfaces = lo
	bind interfaces only = yes
	smb ports = 445
	disable netbios = yes
	server min protocol = SMB3
	load printers = no
	printcap name = /dev/null
[share]
	path = $B/share
	read only = no
	vfs objects = acl_xattr
	acl_xattr:ignore system acls = yes
	ea support = yes
	store dos attributes = yes
	create mask = 0777
	directory mask = 0777
CONF
S="-s $B/samba/smb.conf"
printf 'pw\npw\n' | smbpasswd -c $B/samba/smb.conf -a -s root || { echo "FAIL: smbpasswd"; exit 1; }
smbd $S -D || { echo "FAIL: smbd"; exit 1; }
for i in $(seq 50); do smbclient $S -N -L 127.0.0.1 >/dev/null 2>&1 && break; sleep 0.2; done

mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:/run/smbx
rpc.mountd
rpc.nfsd 4

# $1 server name, $2 directory it shares
run() {
    echo "=== $1"
    mount -t cifs //127.0.0.1/share $B/s \
        -o username=root,password=pw,uid=1000,vers=3.1.1,serverino,cifsacl,mfsymlinks,actimeo=0,closetimeo=0 ||
        { echo "FAIL: $1 mount cifs"; ls $B/samba; tail -80 $B/samba/log* 2>/dev/null;
          smbclient $S -U root%pw //127.0.0.1/share -c ls; dmesg | tail -20; return; }
    grep " $B/s " /proc/mounts
    exportfs -o $opts,fsid=7 127.0.0.1:$B/s || { echo "FAIL: $1 exportfs"; return; }
    for v in 4.2 4.1 3; do
        if [ $v = 3 ]; then src=127.0.0.1:$B/s; else src=127.0.0.1:/s; fi
        mount -t nfs -o vers=$v,nolock,actimeo=0 $src $B/c ||
            { echo "FAIL: $1 mount nfs $v"; continue; }
        echo "== $1 NFSv$v"
        python3 -I -u $G/smb-export-check.py $B/c $2 $B/s "$S" $v $1
        umount $B/c
    done
    exportfs -u 127.0.0.1:$B/s
    umount $B/s || echo "FAIL: $1 umount cifs"
}

run samba $B/share
kill $(cat $B/samba/pid/smbd.pid) 2>/dev/null
sleep 1

# ksmbd, the in-kernel server, on the same kind of share.
cat > $B/ksmbd/ksmbd.conf <<CONF
[global]
	bind interfaces only = yes
	interfaces = lo
	server min protocol = SMB3
[share]
	path = $B/kshare
	read only = no
	vfs objects = acl_xattr
CONF
K="-C $B/ksmbd/ksmbd.conf -P $B/ksmbd/ksmbdpwd.db"
if ksmbd.adduser $K -a root -p pw >/dev/null 2>&1 ||
   ksmbd.adduser --config=$B/ksmbd/ksmbd.conf --pwddb=$B/ksmbd/ksmbdpwd.db --add-user=root --password=pw; then
    ksmbd.mountd $K || echo "FAIL: ksmbd.mountd"
    sleep 1
    run ksmbd $B/kshare
    ksmbd.control -s 2>/dev/null
else
    echo "FAIL: ksmbd.adduser"
fi

rpc.nfsd 0
exportfs -ua

if dmesg | grep -E -A40 'BUG:|KASAN|WARNING:|Oops|general protection' | head -80 | grep -E 'BUG:|KASAN|WARNING:|Oops|general protection|RIP:|Call Trace|^\[.*\]  [a-z_]'; then
    echo "FAIL: kernel complained"
else
    echo "PASS: no kernel complaint"
fi
