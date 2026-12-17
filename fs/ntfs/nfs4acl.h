/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Conversion between a self-relative security descriptor and an NFSv4 ACL.
 * Nothing here depends on how the descriptor is stored.
 */

#ifndef _LINUX_NTFS_NFS4ACL_H
#define _LINUX_NTFS_NFS4ACL_H

#include <linux/nfs4_acl.h>

struct nfs4_acl *ntsd_to_nfs4_acl(const void *sd, size_t sd_len,
				  enum nfs4_acl_type type);
void *ntsd_from_nfs4_acl(const void *old_sd, size_t old_len,
			 enum nfs4_acl_type type, const struct nfs4_acl *acl,
			 size_t *sd_len);

#endif /* _LINUX_NTFS_NFS4ACL_H */
