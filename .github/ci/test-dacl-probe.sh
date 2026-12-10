#!/bin/sh
# Released tools that already speak the dacl, against a server that carries
# OWNER_RIGHTS@ in the dacl (xdacl off, fs.nfs4_acl_legacy_extended=1): does
# a read and write back through the dacl keep the entry?  Nothing is judged;
# the rows are the record.
set -u
uname -r
. .github/ci/ownerrights-lib.sh
. .github/ci/xdacl-lib.sh
prep
T=$PWD/.reltools/bin		# nfs4-acl-tools 0.4.2, as released
B=/run/dp
mkdir -p $B; mount -t tmpfs tmpfs $B
mkdir $B/srv $B/m
echo 2 > /sys/module/kernel/parameters/shmem_nfs4acl
mount -t tmpfs -o mode=0777 tmpfs $B/srv
echo 0 > /sys/module/kernel/parameters/shmem_nfs4acl
S=$B/srv
nfsd_up $B $S 1
switches 0 1
mount -t nfs4 -o vers=4.2 127.0.0.1:/srv $B/m || echo "MOUNT FAILED"
C=$B/m
mkdir $S/sh; chmod 777 $S/sh

show() { # <label> <name on the mount>
	echo "--- $1"
	echo "server (xdacl, local):"; full $S/sh/$2 | sed 's/^/    /'
	echo "server OWNER_RIGHTS@ count: $(full $S/sh/$2 | count)"
}
reset() { rm -f $S/sh/$1; echo a > $S/sh/$1; chown 2001:3000 $S/sh/$1; $XS -s "$(shape mid)" $S/sh/$1; }
run() { echo "\$ $*"; o=$("$@" 2>&1); r=$?; [ -z "$o" ] || printf '%s\n' "$o" | sed 's/^/    /'; echo "    rc=$r"; }

echo; echo "##### 0. what the client is offered"
reset f0
run getfattr -d -m - -e hex $C/sh/f0
run $T/nfs4_getfacl $C/sh/f0
run $T/nfs4_getfacl --dacl $C/sh/f0
run nfs4_getfacl $C/sh/f0
show "f0 as set" f0

echo; echo "##### 1. nfs4-acl-tools 0.4.2 --dacl: read, add a line, write back"
reset f1
$T/nfs4_getfacl --dacl $C/sh/f1 > $W/d1.txt; echo "read rc=$?"; sed 's/^/    /' $W/d1.txt
grep -v '^#' $W/d1.txt > $W/d1b.txt; echo 'A::2003:r' >> $W/d1b.txt
run $T/nfs4_setfacl --dacl -S $W/d1b.txt $C/sh/f1
show "after setfacl --dacl -S (read + one line)" f1
reset f1
run $T/nfs4_setfacl --dacl -a A::2003:r $C/sh/f1
show "after setfacl --dacl -a" f1
reset f1
run $T/nfs4_setfacl --dacl -x A::EVERYONE@:rtncy $C/sh/f1
show "after setfacl --dacl -x EVERYONE@" f1
echo "-- the same with the acl (no --dacl), 0.4.2"
reset f1
run $T/nfs4_setfacl -a A::2003:r $C/sh/f1
show "after setfacl -a (acl)" f1
echo "-- the distribution's $(dpkg-query -W -f '${Version}' nfs4-acl-tools 2>/dev/null)"
reset f1
run nfs4_setfacl --dacl -a A::2003:r $C/sh/f1
run nfs4_setfacl -a A::2003:r $C/sh/f1
show "after distribution nfs4_setfacl -a (acl)" f1

echo; echo "##### 2. getfattr / setfattr system.nfs4_dacl, whole value"
reset f2
run getfattr -e hex -n system.nfs4_dacl $C/sh/f2
v=$(getfattr -e hex -n system.nfs4_dacl $C/sh/f2 2>/dev/null | sed -n 's/^system.nfs4_dacl=//p')
run setfattr -n system.nfs4_dacl -v "$v" $C/sh/f2
show "after raw dacl written back" f2
getfattr -e hex -n system.nfs4_acl $C/sh/f2 > /dev/null 2>&1
v=$(getfattr -e hex -n system.nfs4_acl $C/sh/f2 2>/dev/null | sed -n 's/^system.nfs4_acl=//p')
run setfattr -n system.nfs4_acl -v "$v" $C/sh/f2
show "after raw acl written back" f2

echo; echo "##### 3. Samba vfs_nfs4acl_xattr encoding=nfs"
run smbd --version
SM=$B/samba
mkdir -p $SM/priv $SM/lock $SM/state $SM/cache $SM/pid $SM/log
for d in /var/lib/samba /run/samba /var/log/samba /var/cache/samba; do
	[ -d $d ] && mount -t tmpfs tmpfs $d
done
share() { # name xattr version numeric
	cat <<S
[$1]
	path = $C/sh
	read only = no
	vfs objects = nfs4acl_xattr
	nfs4acl_xattr:encoding = nfs
	nfs4acl_xattr:version = $3
	nfs4acl_xattr:xattr_name = $2
	nfs4acl_xattr:nfs4_id_numeric = $4
	nfs4:mode = simple
	nfs4:chown = yes
	admin users = root
S
}
{
cat <<S
[global]
	server role = standalone server
	workgroup = WG
	netbios name = DP
	passdb backend = tdbsam
	private dir = $SM/priv
	lock directory = $SM/lock
	state directory = $SM/state
	cache directory = $SM/cache
	pid directory = $SM/pid
	ncalrpc dir = $SM/lock/ncalrpc
	log file = $SM/log/log.%m
	log level = 3 vfs:10
	interfaces = lo
	bind interfaces only = yes
	smb ports = 445
	disable spoolss = yes
	load printers = no
S
share dacl41n system.nfs4_dacl 41 yes
share dacl41 system.nfs4_dacl 41 no
share acl41 system.nfs4_acl 41 yes
share acl40 system.nfs4_acl 40 yes
} > $SM/smb.conf
printf 'pw\npw\n' | smbpasswd -c $SM/smb.conf -s -a root
smbd -s $SM/smb.conf -D; sleep 3
pgrep -a smbd | head -3
U='-U root%pw'
for sh in dacl41n dacl41 acl41 acl40; do
	f=s_$sh
	echo; echo "### share $sh"
	reset $f
	run smbcacls $U //127.0.0.1/$sh $f
	run smbcacls $U --numeric //127.0.0.1/$sh $f
	show "$sh: before" $f
	run smbcacls $U -a 'ACL:S-1-22-1-2003:ALLOWED/0x0/R' //127.0.0.1/$sh $f
	show "$sh: after smbcacls -a (one line added)" $f
	run smbcacls $U //127.0.0.1/$sh $f
	reset $f
	smbcacls $U //127.0.0.1/$sh $f > $W/sd.txt 2>&1
	run smbcacls $U -S "$(grep '^ACL:' $W/sd.txt | tr '\n' ',' | sed 's/,$//'),ACL:S-1-22-1-2003:ALLOWED/0x0/R" //127.0.0.1/$sh $f
	show "$sh: after smbcacls -S (read, one line added, set whole)" $f
	run smbclient $U //127.0.0.1/$sh -c "ls $f"
done
echo "--- smbd log lines about the ACL"
grep -h -i -E 'nfs4|special|unknown|owner_rights|ignor|skip' $SM/log/log.* 2>/dev/null | grep -v '^$' | head -80
kill $(cat $SM/pid/smbd.pid) 2>/dev/null
umount $C
echo "PASS: the probe rows were printed"
