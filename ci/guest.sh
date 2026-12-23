# Inside the guest, as root.  $1: base, limit or debug.  $2: this directory.
k=$1; T=$2/t.py; I=/home/runner/img
echo "== $(uname -r) $k"
mount -t tmpfs t /mnt; cd /mnt; mkdir ext4 xfs tmp n3 n4 id ov
[ $k = debug ] && I=/mnt
if [ $k != base ]; then
	truncate -s 300M $I/e $I/x; mkfs.ext4 -qF $I/e; mkfs.xfs -qf $I/x
fi
mount -o loop $I/e ext4; mount -o loop $I/x xfs; mount -t tmpfs t tmp
chmod 755 . ext4 xfs tmp
if [ $k = base ]; then
	# A kernel that does not know the entries, on what the other one left.
	python3 $T look,ext4 speed,tmp,base speed,ext4,base
	stat -c '%A %n' ext4/keep; ls -l ext4/keep; getfacl -n ext4/keep
	for f in ext4; do
		chmod 604 $f/keep; echo "chmod $f rc $?"; python3 $T look,$f
		setfacl -b $f/keep; echo "setfacl -b $f rc $?"; python3 $T look,$f
	done
	dmesg | grep -iE 'corrupt|xfs|ext4' | tail -20
	echo "END $k"
	exit
fi
python3 $T fuzz,ext4,ext4 fuzz,tmpfs,tmp refuse,ext4 refuse,tmp \
	inherit,ext4 inherit,tmp unsupported,xfs,95 fuzz,no-limits,ext4,ext4,nolimits || echo "FAIL: local"
mkdir -p /run/lock /run/rpcbind; mount -t tmpfs v /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery /var/lib/nfs/nfsdcltrack /var/lib/nfs/sm
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t nfsd nfsd /proc/fs/nfsd; ip link set lo up; rpcbind -w
exportfs -i -o rw,no_root_squash,insecure,no_subtree_check,fsid=0 127.0.0.1:/mnt/ext4
rpc.mountd; rpc.nfsd 4
mount -t nfs -o noac,vers=3,nolock 127.0.0.1:/mnt/ext4 n3 || echo "FAIL: mount v3"
mount -t nfs4 -o noac,vers=4.2 127.0.0.1:/ n4 || echo "FAIL: mount v4"
python3 $T fuzz,NFSv4,ext4,n4,nfs nfs4view,ext4,n4 unsupported,n4,95 || echo "FAIL: nfs4"
python3 $T fuzz,NFSv3,ext4,n3,nfs unsupported,n3,22,95 || echo "FAIL: nfs3"
umount n3; umount n4; rpc.nfsd 0; exportfs -ua
mount --bind -o X-mount.idmap='u:2000:12000:1000 g:2000:12000:1000' ext4 id &&
	python3 $T shifted,idmapped,ext4,id || echo "FAIL: idmapped"
mkdir tmp/lo tmp/up tmp/wk
mount -t overlay o -o lowerdir=tmp/lo,upperdir=tmp/up,workdir=tmp/wk ov &&
	python3 $T fuzz,overlayfs,ov || echo "FAIL: overlayfs"
[ $k = limit ] && python3 $T speed,tmp,limit speed,ext4,limit
python3 $T image,ext4 look,ext4
echo "-- tools"
getfacl -n ext4/keep; echo "getfacl rc $?"; ls -l ext4/keep; echo "ls rc $?"
cp -p ext4/keep ext4/copy; echo "cp -p rc $?"; getfattr -n system.posix_acl_access -e hex ext4/copy
setfacl -m u:3000:r ext4/keep; echo "setfacl -m rc $?"
rsync -A ext4/keep ext4/rs; echo "rsync rc $?"; getfattr -n system.posix_acl_access -e hex ext4/rs; ls -l ext4/rs; tar --acls -cf tmp/a.tar ext4/keep; echo "tar rc $?"
umount id; umount ext4 xfs || { sleep 2; umount ext4 xfs; }
if e2fsck -fn $I/e > tmp/fs 2>&1; then echo "PASS: e2fsck"; else echo "FAIL: e2fsck"; cat tmp/fs; fi
if xfs_repair -n $I/x > tmp/fs 2>&1; then echo "PASS: xfs_repair"; else echo "FAIL: xfs_repair"; cat tmp/fs; fi
mount -o loop $I/e ext4; mount -o loop $I/x xfs
python3 $T look,ext4; umount ext4 xfs
if dmesg | grep -E 'BUG|WARNING|Oops|KASAN:|UBSAN:'; then echo "FAIL: dmesg"; else echo "PASS: dmesg clean"; fi
echo "END $k"
