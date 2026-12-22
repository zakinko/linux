/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Access from nfsd to the ACLs of an NFSv4 client mount that it exports.
 */
#ifndef _LINUX_NFS_REEXPORT_H
#define _LINUX_NFS_REEXPORT_H

#include <linux/err.h>
#include <linux/nfs4.h>

struct dentry;
struct module;
struct super_block;

/**
 * struct nfs_reexport_ops - what the NFSv4 client lends to nfsd
 * @owner: the client module, held while @get_acl or @set_acl runs
 * @supports_acl: whether a superblock is an NFSv4 mount whose server has the
 *	attribute; false for the superblock of any other filesystem
 * @aclsupport: the server's aclsupport attribute, for a superblock that
 *	@supports_acl accepts
 * @get_acl: see nfs_reexport_get_acl()
 * @set_acl: see nfs_reexport_set_acl()
 *
 * @supports_acl and @aclsupport run in an RCU read-side section and must
 * not sleep.
 */
struct nfs_reexport_ops {
	struct module *owner;
	bool (*supports_acl)(const struct super_block *sb,
			     enum nfs4_acl_type type);
	u32 (*aclsupport)(const struct super_block *sb);
	struct nfs4_acl *(*get_acl)(struct dentry *dentry,
				    enum nfs4_acl_type type);
	int (*set_acl)(struct dentry *dentry, enum nfs4_acl_type type,
		       const struct nfs4_acl *acl);
};

#if IS_ENABLED(CONFIG_NFS_V4_ACL_REEXPORT)
void nfs_reexport_register(const struct nfs_reexport_ops *ops);
void nfs_reexport_unregister(void);

bool nfs_reexport_supports_acl(const struct super_block *sb,
			       enum nfs4_acl_type type);
u32 nfs_reexport_aclsupport(const struct super_block *sb);
struct nfs4_acl *nfs_reexport_get_acl(struct dentry *dentry,
				      enum nfs4_acl_type type);
int nfs_reexport_set_acl(struct dentry *dentry, enum nfs4_acl_type type,
			 const struct nfs4_acl *acl);
#else
static inline void nfs_reexport_register(const struct nfs_reexport_ops *ops)
{
}

static inline void nfs_reexport_unregister(void)
{
}

static inline bool nfs_reexport_supports_acl(const struct super_block *sb,
					     enum nfs4_acl_type type)
{
	return false;
}

static inline u32 nfs_reexport_aclsupport(const struct super_block *sb)
{
	return 0;
}

static inline struct nfs4_acl *nfs_reexport_get_acl(struct dentry *dentry,
						    enum nfs4_acl_type type)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline int nfs_reexport_set_acl(struct dentry *dentry,
				       enum nfs4_acl_type type,
				       const struct nfs4_acl *acl)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_NFS_REEXPORT_H */
