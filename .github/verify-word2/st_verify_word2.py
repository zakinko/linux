from xdrdef.nfs4_const import *
import nfs_ops
op = nfs_ops.NFS4ops()
from .environment import check

def _verify_what_getattr_said(t, env, bit):
    sess = env.c1.new_client_session(env.testname(t))
    res = sess.compound([op.putrootfh(), op.getattr(1 << bit)])
    check(res)
    attrs = res.resarray[-1].obj_attributes
    print("GETATTR %d -> %r" % (bit, attrs))
    res = sess.compound([op.putrootfh(), op.verify(attrs)])
    print("VERIFY  %d -> %s" % (bit, nfsstat4[res.status]))
    v = res.status
    res = sess.compound([op.putrootfh(), op.nverify(attrs)])
    print("NVERIFY %d -> %s" % (bit, nfsstat4[res.status]))
    check(res, NFS4ERR_SAME, "NVERIFY of what GETATTR returned")
    if v != NFS4_OK:
        t.fail("VERIFY of what GETATTR returned gave %s" % nfsstat4[v])

def testVerifyWord0(t, env):
    """VERIFY of a word 0 attribute as GETATTR returned it (control)

    FLAGS: verifyword2
    CODE: VFW0
    """
    _verify_what_getattr_said(t, env, FATTR4_TYPE)

def testVerifyWord1(t, env):
    """VERIFY of a word 1 attribute as GETATTR returned it (control)

    FLAGS: verifyword2
    CODE: VFW1
    """
    _verify_what_getattr_said(t, env, FATTR4_MODE)

def testVerifySuppattrExclcreat(t, env):
    """VERIFY of suppattr_exclcreat (word 2) as GETATTR returned it

    FLAGS: verifyword2
    CODE: VFW2a
    """
    _verify_what_getattr_said(t, env, FATTR4_SUPPATTR_EXCLCREAT)

def testVerifyXattrSupport(t, env):
    """VERIFY of xattr_support (word 2) as GETATTR returned it

    FLAGS: verifyword2
    CODE: VFW2b
    """
    _verify_what_getattr_said(t, env, FATTR4_XATTR_SUPPORT)
