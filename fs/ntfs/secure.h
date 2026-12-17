/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef _LINUX_NTFS_SECURE_H
#define _LINUX_NTFS_SECURE_H

#include <linux/nfs4_acl.h>

struct nfs4_acl *ntfs_get_nfs4_acl(const struct mnt_idmap *idmap,
				   struct dentry *dentry,
				   enum nfs4_acl_type type);
int ntfs_set_nfs4_acl(const struct mnt_idmap *idmap, struct dentry *dentry,
		      enum nfs4_acl_type type, const struct nfs4_acl *acl);

#endif /* _LINUX_NTFS_SECURE_H */
