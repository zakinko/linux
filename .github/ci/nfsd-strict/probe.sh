#!/bin/sh
# Owner (u1) and a non-owner given the same rights by a POSIX ACL (u2),
# over NFSv3 and NFSv4.2.  The export of $B/srv must already be in
# place with the options under test; $1 labels the output.
label=$1
for v in 3 4.2; do
  root=$B/srv
  case $v in 4*) [ -n "${V4ROOT:-}" ] && root=/srv ;; esac
  mkdir -p $B/m
  mount -v -t nfs -o vers=$v,nolock 127.0.0.1:$root $B/m 2>&1 || { echo "FAIL: $label mount v$v"; continue; }
  for who in u1 u2; do
    f=$B/srv/$who
    rm -f $f; printf 'hello\n' > $f; chown u1:u1 $f; chmod 600 $f
    setfacl -m u:u2:rw $f
    sd=$B/sync-$who; rm -rf $sd; mkdir -m 777 $sd
    setpriv --reuid=$who --regid=$who --init-groups $P $B/m/$who $sd > $B/out-$who 2>&1 &
    pid=$!
    i=0; while [ ! -e $sd/ready ] && [ $i -lt 1800 ]; do sleep 0.1; i=$((i+1)); done
    [ -e $sd/ready ] || { echo "$label v$v $who: probe did not open"; cat $B/out-$who; continue; }
    setfacl -b $f; chmod 000 $f
    touch $sd/go; wait $pid || true
    w=owner; [ $who = u2 ] && w=non-owner
    sed "s/^/$label v$v $w /" $B/out-$who
  done
  setpriv --reuid=u1 --regid=u1 --init-groups ${P}-create $B/m/c$v 2>&1 |
    sed "s/^/$label v$v owner-ro /"
  umount -f $B/m
done
