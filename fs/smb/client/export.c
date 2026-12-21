// SPDX-License-Identifier: LGPL-2.1
/*
 *
 *   Copyright (C) International Business Machines  Corp., 2007
 *   Author(s): Steve French (sfrench@us.ibm.com)
 *
 *   Common Internet FileSystem (CIFS) client
 *
 *   Operations related to support for exporting files via NFSD
 *
 */

 /*
  * See Documentation/filesystems/nfs/exporting.rst
  * and examples in fs/exportfs
  *
  * Since cifs is a network file system, an "fsid" must be included for
  * any nfs exports file entries which refer to cifs paths.  In addition
  * the cifs mount must be mounted with the "serverino" option (ie use stable
  * server inode numbers instead of locally generated temporary ones).
  *
  * SMB has no way to open a file by its number: [MS-SMB2] 2.2.13 has the
  * server fail FILE_OPEN_BY_FILE_ID.  A file handle therefore carries the
  * path from the root of the mount as well as the number, and the creation
  * time that cifs_find_inode() uses as a generation.  The inode is looked
  * for in the inode cache first, which is where an open file always is;
  * otherwise the path is walked and the file found there must have the
  * same number and creation time.  A rename elsewhere makes the handle fail
  * to resolve while the file is still there, so the handles are volatile
  * (EXPORT_OP_VOLATILE_FH).  A path too long for the handle leaves only the
  * number, which resolves while the inode is cached.
  */

#include <linux/fs.h>
#include <linux/exportfs.h>
#include <linux/namei.h>
#include "cifsglob.h"
#include "cifs_debug.h"
#include "cifsfs.h"

#ifdef CONFIG_CIFS_NFSD_EXPORT

/*
 * The fixed part of a handle, in host order: it only comes back to us.  A
 * handle is an array of u32, so the 64-bit values are split.
 */
struct cifs_nfs_fh {
	u32 uniqueid[2];
	u32 createtime[2];
	char path[];	/* no leading '/', NUL padded to a u32 */
};

#define CIFS_NFS_FH_WORDS	((int)(sizeof(struct cifs_nfs_fh) / sizeof(u32)))

static bool cifs_can_export(struct super_block *sb)
{
	/* serverino can be turned off at run time, see cifs_iget(). */
	return cifs_sb_flags(CIFS_SB(sb)) & CIFS_MOUNT_SERVER_INUM;
}

static int cifs_encode_fh(struct inode *inode, __u32 *fh, int *max_len,
			  struct inode *parent)
{
	struct cifs_nfs_fh *fid = (struct cifs_nfs_fh *)fh;
	size_t room = (size_t)*max_len * sizeof(u32);
	struct dentry *dentry;
	char *buf, *path;
	size_t len;
	int type = FILEID_SMB_ID;

	if (*max_len < CIFS_NFS_FH_WORDS) {
		*max_len = CIFS_NFS_FH_WORDS;
		return FILEID_INVALID;
	}
	if (!cifs_can_export(inode->i_sb))
		return FILEID_INVALID;

	fid->uniqueid[0] = lower_32_bits(CIFS_I(inode)->uniqueid);
	fid->uniqueid[1] = upper_32_bits(CIFS_I(inode)->uniqueid);
	fid->createtime[0] = lower_32_bits(CIFS_I(inode)->createtime);
	fid->createtime[1] = upper_32_bits(CIFS_I(inode)->createtime);
	*max_len = CIFS_NFS_FH_WORDS;
	room -= sizeof(*fid);
	if (!room)
		return type;

	/* @parent is not needed: the path leads through it. */
	dentry = d_find_alias(inode);
	if (!dentry)
		return type;
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		goto out;
	path = dentry_path_raw(dentry, buf, PATH_MAX);
	if (IS_ERR(path) || !path[1])
		goto out;
	len = strlen(++path);
	if (len > room)
		goto out;	/* only the number, see above */
	memcpy(fid->path, path, len);
	memset(fid->path + len, 0, round_up(len, sizeof(u32)) - len);
	*max_len += (int)DIV_ROUND_UP(len, sizeof(u32));
	type = FILEID_SMB_PATH;
out:
	kfree(buf);
	dput(dentry);
	return type;
}

static u64 cifs_nfs_fh_u64(const u32 *v)
{
	return (u64)v[1] << 32 | v[0];
}

static int cifs_match_nfs_fh(struct inode *inode, void *data)
{
	const struct cifs_nfs_fh *fid = data;

	return CIFS_I(inode)->uniqueid == cifs_nfs_fh_u64(fid->uniqueid) &&
	       CIFS_I(inode)->createtime == cifs_nfs_fh_u64(fid->createtime);
}

static bool cifs_inode_is_open(struct inode *inode)
{
	struct cifsInodeInfo *cinode = CIFS_I(inode);
	bool open;

	spin_lock(&cinode->open_file_lock);
	open = !list_empty(&cinode->openFileList);
	spin_unlock(&cinode->open_file_lock);
	return open;
}

/*
 * nfsd turns every error but -ETIMEDOUT and -ENOMEM into a stale handle,
 * which the client takes as final.  As cifs_d_revalidate() does, take only
 * -ENOENT and -ESTALE to mean the file is gone; a server that could not be
 * reached is worth asking again, so make that -ETIMEDOUT, NFS4ERR_DELAY.
 */
static long cifs_nfs_fh_err(long rc)
{
	switch (rc) {
	case -EAGAIN:
	case -EHOSTDOWN:
	case -EHOSTUNREACH:
	case -ENETUNREACH:
	case -ECONNABORTED:
	case -ECONNREFUSED:
	case -ECONNRESET:
	case -ENOTCONN:
	case -ETIMEDOUT:
		return -ETIMEDOUT;
	default:
		return rc;
	}
}

/* An alias of the inode the handle names, if it is cached. */
static struct dentry *cifs_nfs_fh_cached(struct super_block *sb,
					 struct cifs_nfs_fh *fid)
{
	struct dentry *dentry;
	struct inode *inode;
	unsigned long hash;
	int rc;

	hash = cifs_uniqueid_to_ino_t(cifs_nfs_fh_u64(fid->uniqueid));
	inode = ilookup5(sb, hash, cifs_match_nfs_fh, fid);
	if (!inode)
		return NULL;
	/*
	 * An open file is used through its handle on the server, whatever
	 * its name is now, or if it has none left: a lookup that found the
	 * name gone unhashed the dentry the open file holds.  Any alias
	 * will do (FH4_NOEXPIRE_WITH_OPEN).
	 */
	if (cifs_inode_is_open(inode)) {
		dentry = d_find_any_alias(inode);
		iput(inode);
		return dentry;
	}
	dentry = d_find_alias(inode);
	iput(inode);
	if (!dentry || IS_ROOT(dentry))
		return dentry;
	if (d_unhashed(dentry))
		goto drop;
	/*
	 * The file may have been renamed by another client, and the name in
	 * the dentry would reach another file or none: check it as a lookup
	 * does, within the attribute cache time.  A stale dentry left hashed
	 * would also make cifs_iget() see an inode number collision when the
	 * new name is looked up.
	 */
	rc = cifs_revalidate_dentry_attr(dentry);
	if (rc == -ENOENT || rc == -ESTALE ||
	    (!rc && !cifs_match_nfs_fh(d_inode(dentry), fid))) {
		d_invalidate(dentry);
		goto drop;
	}
	if (rc) {
		dput(dentry);
		return ERR_PTR(cifs_nfs_fh_err(rc));
	}
	return dentry;
drop:
	dput(dentry);
	return NULL;
}

/*
 * Walk @len bytes of @path from the root; with @parent, stop before the
 * last component.  The path comes from the network: a component that is
 * empty, "." or ".." is refused.
 */
static struct dentry *cifs_walk(struct super_block *sb, const char *path,
				size_t len, bool parent)
{
	struct dentry *dentry = dget(sb->s_root);
	const char *end = path + len;

	while (path < end) {
		const char *slash = memchr(path, '/', (size_t)(end - path));
		size_t n = (size_t)((slash ? slash : end) - path);
		struct dentry *child;

		if (parent && !slash)
			break;
		if (!n || (n == 1 && path[0] == '.') ||
		    (n == 2 && path[0] == '.' && path[1] == '.') ||
		    memchr(path, '\0', n)) {
			dput(dentry);
			return ERR_PTR(-ESTALE);
		}
		/* A handle from the network may lead through a file. */
		if (!d_can_lookup(dentry)) {
			dput(dentry);
			return ERR_PTR(-ESTALE);
		}
		/* n is within a file handle */
		child = lookup_noperm_positive_unlocked(&QSTR_LEN(path, (u32)n),
							dentry);
		dput(dentry);
		if (IS_ERR(child))
			return ERR_PTR(cifs_nfs_fh_err(PTR_ERR(child)));
		dentry = child;
		path += n;
		if (slash)
			path++;
	}
	return dentry;
}

static struct cifs_nfs_fh *cifs_nfs_fh_check(struct fid *fh, int fh_len,
					     int fh_type, size_t *path_len)
{
	struct cifs_nfs_fh *fid = (struct cifs_nfs_fh *)fh->raw;

	if (fh_len < CIFS_NFS_FH_WORDS)
		return NULL;
	switch (fh_type) {
	case FILEID_SMB_ID:
		*path_len = 0;
		return fid;
	case FILEID_SMB_PATH:
		*path_len = strnlen(fid->path,
				    (size_t)(fh_len - CIFS_NFS_FH_WORDS) *
				    sizeof(u32));
		return *path_len ? fid : NULL;
	default:
		return NULL;
	}
}

static struct dentry *cifs_fh_to_dentry(struct super_block *sb,
					struct fid *fh, int fh_len,
					int fh_type)
{
	struct cifs_nfs_fh *fid;
	struct dentry *dentry;
	struct inode *inode;
	size_t len;

	fid = cifs_nfs_fh_check(fh, fh_len, fh_type, &len);
	if (!fid || !cifs_can_export(sb))
		return ERR_PTR(-ESTALE);

	dentry = cifs_nfs_fh_cached(sb, fid);
	if (dentry)
		return dentry;
	if (!len)
		return ERR_PTR(-ESTALE);

	dentry = cifs_walk(sb, fid->path, len, false);
	if (IS_ERR(dentry))
		return dentry;
	inode = d_inode(dentry);
	if (!cifs_match_nfs_fh(inode, fid)) {
		/* Something else has the name now. */
		dput(dentry);
		return ERR_PTR(-ESTALE);
	}
	return dentry;
}

static struct dentry *cifs_fh_to_parent(struct super_block *sb,
					struct fid *fh, int fh_len,
					int fh_type)
{
	struct cifs_nfs_fh *fid;
	size_t len;

	fid = cifs_nfs_fh_check(fh, fh_len, fh_type, &len);
	if (!fid || !len || !cifs_can_export(sb))
		return ERR_PTR(-ESTALE);
	return cifs_walk(sb, fid->path, len, true);
}

/*
 * cifs_fh_to_dentry() returns a connected dentry or none, so nothing is
 * left to reconnect, and the server has no way to name the parent of a
 * file by its number.
 */
static struct dentry *cifs_get_parent(struct dentry *dentry)
{
	return ERR_PTR(-ESTALE);
}

const struct export_operations cifs_export_ops = {
	.encode_fh = cifs_encode_fh,
	.fh_to_dentry = cifs_fh_to_dentry,
	.fh_to_parent = cifs_fh_to_parent,
	.get_parent = cifs_get_parent,
	/*
	 * Remote, with no atomic change attribute, as for NFS.  Windows
	 * refuses to delete an open file, and cifs writes back on close.
	 */
	.flags = EXPORT_OP_VOLATILE_FH | EXPORT_OP_REMOTE_FS |
		 EXPORT_OP_NOATOMIC_ATTR | EXPORT_OP_NOWCC |
		 EXPORT_OP_CLOSE_BEFORE_UNLINK | EXPORT_OP_FLUSH_ON_CLOSE,
};

#endif /* CONFIG_CIFS_NFSD_EXPORT */
