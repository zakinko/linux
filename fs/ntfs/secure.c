// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Security descriptors of files, as NFSv4 ACLs
 *
 * A descriptor is either the file's own $SECURITY_DESCRIPTOR attribute or,
 * on NTFS 3.x, one shared through $Secure: the security_id in the file's
 * $STANDARD_INFORMATION is the key of $SII, whose entry says where in $SDS
 * the descriptor is.  Access is still decided by the mode; the ACL is only
 * read and written.
 */

#include <linux/fs.h>
#include <linux/nfs4_acl.h>

#include "ntfs.h"
#include "layout.h"
#include "attrib.h"
#include "inode.h"
#include "volume.h"
#include "mft.h"
#include "index.h"
#include "../smb/common/smb_nfs4acl.h"
#include "secure.h"

static __le16 sii_name[] = { cpu_to_le16('$'), cpu_to_le16('S'),
			     cpu_to_le16('I'), cpu_to_le16('I'), 0 };
static __le16 sds_name[] = { cpu_to_le16('$'), cpu_to_le16('S'),
			     cpu_to_le16('D'), cpu_to_le16('S'), 0 };

/*
 * Ids below this are not in $Secure.  There is no published specification;
 * the value is SECURITY_ID_FIRST in fs/ntfs3/ntfs.h.
 */
#define NTFS_SECURITY_ID_FIRST	0x100

/*
 * The largest descriptor read or written.  ntfs_attr_readall() reads no
 * more than 64KiB, and ntfs3 bounds a descriptor in $SDS the same way, so
 * a larger one could be written but not read back.
 */
#define NTFS_SD_MAX_SIZE	0x10000

/* Unlike ntfs_attr_exist(), tell a lookup error from absence. */
static int ntfs_sd_attr_lookup(struct ntfs_inode *ni)
{
	struct ntfs_attr_search_ctx *ctx;
	struct mft_record *m;
	int err;

	m = map_mft_record(ni);
	if (IS_ERR(m))
		return PTR_ERR(m);
	ctx = ntfs_attr_get_search_ctx(ni, m);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	err = ntfs_attr_lookup(AT_SECURITY_DESCRIPTOR, AT_UNNAMED, 0,
			       CASE_SENSITIVE, 0, NULL, 0, ctx);
	ntfs_attr_put_search_ctx(ctx);
out:
	unmap_mft_record(ni);
	return err;
}

/*
 * ntfs_index_lookup() collates by the rule the index root names.  $SII is
 * keyed by a 4-byte security_id; any other rule would compare our key as
 * something larger, so refuse it before searching.
 */
static int ntfs_sii_check(struct ntfs_inode *secure_ni)
{
	struct index_root *ir;
	s64 size;
	int err = 0;

	ir = ntfs_attr_readall(secure_ni, AT_INDEX_ROOT, sii_name, 4, &size);
	if (IS_ERR(ir))
		return PTR_ERR(ir);
	if (size < sizeof(*ir) || ir->collation_rule != COLLATION_NTOFS_ULONG)
		err = -EIO;
	kvfree(ir);
	return err;
}

/* The security_id of @ni, or 0 for a version 1.2 $STANDARD_INFORMATION. */
static int ntfs_get_security_id(struct ntfs_inode *ni, u32 *id)
{
	struct ntfs_attr_search_ctx *ctx;
	struct standard_information *si;
	struct mft_record *m;
	int err;

	*id = 0;
	m = map_mft_record(ni);
	if (IS_ERR(m))
		return PTR_ERR(m);
	ctx = ntfs_attr_get_search_ctx(ni, m);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	err = ntfs_attr_lookup(AT_STANDARD_INFORMATION, NULL, 0,
			       CASE_SENSITIVE, 0, NULL, 0, ctx);
	if (err)
		goto put;
	if (ctx->attr->non_resident) {
		err = -EIO;
		goto put;
	}
	if (le32_to_cpu(ctx->attr->data.resident.value_length) >=
	    offsetofend(struct standard_information, ver.v3.security_id)) {
		si = (struct standard_information *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->data.resident.value_offset));
		*id = le32_to_cpu(si->ver.v3.security_id);
	}
put:
	ntfs_attr_put_search_ctx(ctx);
out:
	unmap_mft_record(ni);
	return err;
}

/* Clear the security_id of @ni, so that its own descriptor is used. */
static int ntfs_clear_security_id(struct ntfs_inode *ni)
{
	struct ntfs_attr_search_ctx *ctx;
	struct standard_information *si;
	struct mft_record *m;
	int err;

	m = map_mft_record(ni);
	if (IS_ERR(m))
		return PTR_ERR(m);
	ctx = ntfs_attr_get_search_ctx(ni, m);
	if (!ctx) {
		err = -ENOMEM;
		goto out;
	}
	err = ntfs_attr_lookup(AT_STANDARD_INFORMATION, NULL, 0,
			       CASE_SENSITIVE, 0, NULL, 0, ctx);
	if (!err && !ctx->attr->non_resident &&
	    le32_to_cpu(ctx->attr->data.resident.value_length) >=
	    offsetofend(struct standard_information, ver.v3.security_id)) {
		si = (struct standard_information *)((u8 *)ctx->attr +
			le16_to_cpu(ctx->attr->data.resident.value_offset));
		if (si->ver.v3.security_id) {
			si->ver.v3.security_id = 0;
			mark_mft_record_dirty(ctx->ntfs_ino);
		}
	}
	ntfs_attr_put_search_ctx(ctx);
out:
	unmap_mft_record(ni);
	return err;
}

/* Read the descriptor @id from $Secure. */
static void *ntfs_read_secure(struct ntfs_volume *vol, u32 id, size_t *len)
{
	struct security_descriptor_header hdr, sds_hdr;
	struct ntfs_index_context *ictx;
	struct ntfs_inode *secure_ni;
	struct sii_index_key key;
	struct inode *sds_vi;
	u64 off;
	u32 size;
	void *sd;
	s64 n;
	int err;

	if (!vol->secure_ino)
		return ERR_PTR(-EIO);
	secure_ni = NTFS_I(vol->secure_ino);
	key.security_id = cpu_to_le32(id);

	mutex_lock(&secure_ni->mrec_lock);
	err = ntfs_sii_check(secure_ni);
	if (err) {
		mutex_unlock(&secure_ni->mrec_lock);
		return ERR_PTR(err);
	}
	ictx = ntfs_index_ctx_get(secure_ni, sii_name, 4);
	if (!ictx) {
		mutex_unlock(&secure_ni->mrec_lock);
		return ERR_PTR(-ENOMEM);
	}
	err = ntfs_index_lookup(&key, sizeof(key), ictx);
	if (!err) {
		/*
		 * ictx->data is the key.  The header is the entry's data,
		 * which an entry in the index root has not had checked.
		 */
		struct index_entry *ie = ictx->entry;
		u16 doff = le16_to_cpu(ie->data.vi.data_offset);
		u16 dlen = le16_to_cpu(ie->data.vi.data_length);

		if (dlen >= sizeof(hdr) &&
		    (u32)doff + sizeof(hdr) <= le16_to_cpu(ie->length))
			memcpy(&hdr, (u8 *)ie + doff, sizeof(hdr));
		else
			err = -EIO;
	}
	ntfs_index_ctx_put(ictx);
	mutex_unlock(&secure_ni->mrec_lock);
	if (err)
		return ERR_PTR(err == -ENOENT ? -EIO : err);

	off = le64_to_cpu(hdr.offset);
	size = le32_to_cpu(hdr.length);
	if (hdr.security_id != key.security_id || size <= sizeof(hdr) ||
	    size - sizeof(hdr) > NTFS_SD_MAX_SIZE || off > S64_MAX - size)
		return ERR_PTR(-EIO);
	size -= sizeof(hdr);

	sds_vi = ntfs_attr_iget(vol->secure_ino, AT_DATA, sds_name, 4);
	if (IS_ERR(sds_vi))
		return ERR_CAST(sds_vi);
	/* The index entry is a copy of the header in $SDS (ntfs3 checks it too). */
	n = ntfs_inode_attr_pread(sds_vi, off, sizeof(sds_hdr), (u8 *)&sds_hdr);
	if (n != sizeof(sds_hdr) || memcmp(&hdr, &sds_hdr, sizeof(hdr))) {
		sd = ERR_PTR(n < 0 ? n : -EIO);
		goto out;
	}
	sd = kvmalloc(size, GFP_NOFS);
	if (!sd) {
		sd = ERR_PTR(-ENOMEM);
		goto out;
	}
	n = ntfs_inode_attr_pread(sds_vi, off + sizeof(hdr), size, sd);
	if (n != size) {
		kvfree(sd);
		sd = ERR_PTR(n < 0 ? n : -EIO);
		goto out;
	}
	*len = size;
out:
	iput(sds_vi);
	return sd;
}

/*
 * The descriptor in force for @ni, from kvmalloc(), or NULL if it has none.
 * A security_id takes precedence over the attribute, as in ntfs3.
 */
static void *ntfs_read_sd(struct ntfs_inode *ni, size_t *len)
{
	void *sd;
	s64 size;
	u32 id;
	int err;

	mutex_lock(&ni->mrec_lock);
	err = ntfs_get_security_id(ni, &id);
	if (err) {
		mutex_unlock(&ni->mrec_lock);
		return ERR_PTR(err);
	}
	if (id < NTFS_SECURITY_ID_FIRST) {
		err = ntfs_sd_attr_lookup(ni);
		if (err == -ENOENT) {
			sd = NULL;
		} else if (err) {
			sd = ERR_PTR(err);
		} else {
			sd = ntfs_attr_readall(ni, AT_SECURITY_DESCRIPTOR,
					       AT_UNNAMED, 0, &size);
			if (!IS_ERR(sd))
				*len = size;
		}
		mutex_unlock(&ni->mrec_lock);
		return sd;
	}
	mutex_unlock(&ni->mrec_lock);
	return ntfs_read_secure(ni->vol, id, len);
}

struct nfs4_acl *ntfs_get_nfs4_acl(const struct mnt_idmap *idmap,
				   struct dentry *dentry,
				   enum nfs4_acl_type type)
{
	struct ntfs_inode *ni = NTFS_I(d_inode(dentry));
	struct nfs4_acl *acl;
	size_t len = 0;
	void *sd;

	sd = ntfs_read_sd(ni, &len);
	if (IS_ERR(sd))
		return ERR_CAST(sd);
	if (!sd) {
		/* No descriptor is no DACL: everyone has every right. */
		static const struct security_descriptor_relative none = {
			.revision = 1,
			.control = SE_SELF_RELATIVE,
		};

		return ntsd_to_nfs4_acl(&none, sizeof(none), type, NULL);
	}
	acl = ntsd_to_nfs4_acl(sd, len, type, NULL);
	if (IS_ERR(acl) && PTR_ERR(acl) == -EIO)
		ntfs_error(ni->vol->sb,
			   "Corrupt security descriptor of inode 0x%llx.",
			   (unsigned long long)ni->mft_no);
	kvfree(sd);
	return acl;
}

/* Replace the attribute of @ni with @sd, keeping the old one on failure. */
static int ntfs_write_sd(struct ntfs_inode *ni, void *sd, size_t len,
			 struct inode **old_vi)
{
	void *old = NULL;
	s64 old_len = 0;
	int err;

	err = ntfs_sd_attr_lookup(ni);
	if (err && err != -ENOENT)
		return err;
	if (!err) {
		old = ntfs_attr_readall(ni, AT_SECURITY_DESCRIPTOR, AT_UNNAMED,
					0, &old_len);
		if (IS_ERR(old))
			return PTR_ERR(old);
		err = ntfs_attr_remove(ni, AT_SECURITY_DESCRIPTOR, AT_UNNAMED,
				       0, old_vi);
		if (err)
			goto out;
	}
	err = ntfs_attr_add(ni, AT_SECURITY_DESCRIPTOR, AT_UNNAMED, 0, sd, len);
	if (err) {
		if (old && ntfs_attr_add(ni, AT_SECURITY_DESCRIPTOR, AT_UNNAMED,
					 0, old, old_len))
			ntfs_error(ni->vol->sb,
				   "Failed to restore the security descriptor of inode 0x%llx.",
				   (unsigned long long)ni->mft_no);
		goto out;
	}
	/*
	 * The attribute is used only without a security_id.  If this fails,
	 * the $Secure descriptor stays in force, as it was before, and the
	 * attribute replaced was not in use.
	 */
	err = ntfs_clear_security_id(ni);
out:
	kvfree(old);
	return err;
}

int ntfs_set_nfs4_acl(const struct mnt_idmap *idmap, struct dentry *dentry,
		      enum nfs4_acl_type type, const struct nfs4_acl *acl)
{
	struct inode *inode = d_inode(dentry);
	struct ntfs_inode *ni = NTFS_I(inode);
	struct inode *old_vi = NULL;
	size_t old_len = 0, len;
	void *old, *sd;
	int err;

	/* Access is decided by the mode, so the ACL is the owner's, as chmod. */
	if (!inode_owner_or_capable(idmap, inode))
		return -EPERM;
	if (NVolShutdown(ni->vol))
		return -EIO;

	old = ntfs_read_sd(ni, &old_len);
	if (IS_ERR(old))
		return PTR_ERR(old);
	sd = ntsd_from_nfs4_acl(old, old_len, type, acl, NULL, &len);
	kvfree(old);
	if (IS_ERR(sd))
		return PTR_ERR(sd);
	if (len > NTFS_SD_MAX_SIZE) {
		kfree(sd);
		return -E2BIG;
	}

	mutex_lock(&ni->mrec_lock);
	err = ntfs_write_sd(ni, sd, len, &old_vi);
	mutex_unlock(&ni->mrec_lock);
	if (old_vi)
		iput(old_vi);
	kfree(sd);
	if (err)
		return err;
	inode_set_ctime_current(inode);
	mark_inode_dirty(inode);
	return 0;
}
