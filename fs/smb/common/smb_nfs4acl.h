/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Conversion between a self-relative security descriptor and an NFSv4 ACL.
 * Nothing here depends on how the descriptor is stored.
 */

#ifndef _SMB_NFS4ACL_H
#define _SMB_NFS4ACL_H

#include <linux/nfs4_acl.h>

struct smb_sid;

/**
 * struct ntsd_idmap - how SIDs and local ids correspond
 * @sid_to_id: fill in @ace->whotype, the id and %NFS4_ACE_IDENTIFIER_GROUP
 *	for @sid and return 0, or return -ENOENT to show it as its string
 * @id_to_sid: the SID of the uid or gid @ace names; an error refuses the ACL
 * @data: passed to both
 *
 * Where none is given, every SID but Everyone is shown as its string, and
 * an ACL that names a local id is refused.
 */
struct ntsd_idmap {
	int (*sid_to_id)(void *data, const struct smb_sid *sid,
			 struct nfs4_ace *ace);
	int (*id_to_sid)(void *data, const struct nfs4_ace *ace,
			 struct smb_sid *sid);
	void *data;
};

struct nfs4_acl *ntsd_to_nfs4_acl(const void *sd, size_t sd_len,
				  enum nfs4_acl_type type,
				  const struct ntsd_idmap *map);
void *ntsd_from_nfs4_acl(const void *old_sd, size_t old_len,
			 enum nfs4_acl_type type, const struct nfs4_acl *acl,
			 const struct ntsd_idmap *map, size_t *sd_len);

#endif /* _SMB_NFS4ACL_H */
