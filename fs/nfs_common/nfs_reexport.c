// SPDX-License-Identifier: GPL-2.0-only
/*
 * Helper for nfsd to reach the ACLs of an NFSv4 client mount.
 *
 * nfsd and the client are separate modules, and either may be absent.  The
 * client registers its operations here, and nfsd calls them through here.
 */

#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/nfs_reexport.h>
#include <linux/rcupdate.h>

static const struct nfs_reexport_ops __rcu *nfs_reexport_client_ops;

/**
 * nfs_reexport_register - install the NFSv4 client's operations
 * @ops: the operations, valid until nfs_reexport_unregister() returns
 */
void nfs_reexport_register(const struct nfs_reexport_ops *ops)
{
	rcu_assign_pointer(nfs_reexport_client_ops, ops);
}
EXPORT_SYMBOL_GPL(nfs_reexport_register);

/**
 * nfs_reexport_unregister - remove the NFSv4 client's operations
 *
 * On return none of them is running: the synchronize_rcu() waits for those
 * that do not sleep, and the module reference excludes the others.
 */
void nfs_reexport_unregister(void)
{
	RCU_INIT_POINTER(nfs_reexport_client_ops, NULL);
	synchronize_rcu();
}
EXPORT_SYMBOL_GPL(nfs_reexport_unregister);

/**
 * nfs_reexport_supports_acl - whether an ACL attribute can be passed through
 * @sb: superblock of the exported filesystem
 * @type: acl, dacl or sacl
 *
 * Return: true if @sb is an NFSv4 mount and its server has the attribute.
 */
bool nfs_reexport_supports_acl(const struct super_block *sb,
			       enum nfs4_acl_type type)
{
	const struct nfs_reexport_ops *ops;
	bool ret;

	rcu_read_lock();
	ops = rcu_dereference(nfs_reexport_client_ops);
	ret = ops && ops->supports_acl(sb, type);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(nfs_reexport_supports_acl);

/**
 * nfs_reexport_aclsupport - the aclsupport attribute of a re-exported mount
 * @sb: superblock of the exported filesystem
 *
 * Return: what the server reported, or 0 where its ACLs are not passed
 * through.
 */
u32 nfs_reexport_aclsupport(const struct super_block *sb)
{
	const struct nfs_reexport_ops *ops;
	u32 ret = 0;

	rcu_read_lock();
	ops = rcu_dereference(nfs_reexport_client_ops);
	if (ops && ops->supports_acl(sb, NFS4ACL_ACL))
		ret = ops->aclsupport(sb);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(nfs_reexport_aclsupport);

/*
 * Get the operations for a call that sleeps.  The caller must module_put()
 * the owner of what this returns.
 */
static const struct nfs_reexport_ops *
nfs_reexport_get_ops(const struct super_block *sb, enum nfs4_acl_type type)
{
	const struct nfs_reexport_ops *ops;

	rcu_read_lock();
	ops = rcu_dereference(nfs_reexport_client_ops);
	if (ops && (!ops->supports_acl(sb, type) ||
		    !try_module_get(ops->owner)))
		ops = NULL;
	rcu_read_unlock();
	return ops;
}

/**
 * nfs_reexport_get_acl - read an ACL from the server of a re-exported mount
 * @dentry: the object on the client mount
 * @type: acl, dacl or sacl
 *
 * May sleep.  Any @who_str in the result is part of the same allocation.
 *
 * Return: the ACL, which the caller must kvfree(), or an ERR_PTR;
 * -ESERVERFAULT if it is larger than the client can read.
 */
struct nfs4_acl *nfs_reexport_get_acl(struct dentry *dentry,
				      enum nfs4_acl_type type)
{
	const struct nfs_reexport_ops *ops;
	struct nfs4_acl *acl;

	ops = nfs_reexport_get_ops(dentry->d_sb, type);
	if (!ops)
		return ERR_PTR(-EOPNOTSUPP);
	acl = ops->get_acl(dentry, type);
	module_put(ops->owner);
	return acl;
}
EXPORT_SYMBOL_GPL(nfs_reexport_get_acl);

/**
 * nfs_reexport_set_acl - set an ACL on the server of a re-exported mount
 * @dentry: the object on the client mount
 * @type: acl, dacl or sacl
 * @acl: the ACL to set
 *
 * May sleep.  Whether the caller may set the ACL is for the server to decide.
 *
 * Return: 0 or a negative errno; -NFS4ERR_BADOWNER, for want of an errno,
 * if a principal has no name that the server accepts.
 */
int nfs_reexport_set_acl(struct dentry *dentry, enum nfs4_acl_type type,
			 const struct nfs4_acl *acl)
{
	const struct nfs_reexport_ops *ops;
	int ret;

	ops = nfs_reexport_get_ops(dentry->d_sb, type);
	if (!ops)
		return -EOPNOTSUPP;
	ret = ops->set_acl(dentry, type, acl);
	module_put(ops->owner);
	return ret;
}
EXPORT_SYMBOL_GPL(nfs_reexport_set_acl);

MODULE_DESCRIPTION("NFSv4 ACL access for re-exported NFS mounts");
MODULE_LICENSE("GPL");
