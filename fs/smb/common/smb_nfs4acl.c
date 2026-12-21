// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Conversion between a self-relative security descriptor and an NFSv4 ACL
 *
 * The descriptor is that of [MS-DTYP] 2.4.6, with the SID, ACL and ACE of
 * 2.4.2.2, 2.4.5 and 2.4.4, as fs/smb/common/smbacl.h defines them.  The
 * NFSv4 ACE is that of RFC 8881 6.2.1.  Nothing here knows where the
 * descriptor is stored, and everything in it is checked before use: it
 * comes from a disk or from a server.
 *
 *	NT ([MS-DTYP] 2.4.4.1)		NFSv4 (RFC 8881 6.2.1)
 *	type
 *	ACCESS_ALLOWED		0x00	ACE4_ACCESS_ALLOWED_ACE_TYPE	0
 *	ACCESS_DENIED		0x01	ACE4_ACCESS_DENIED_ACE_TYPE	1
 *	SYSTEM_AUDIT		0x02	ACE4_SYSTEM_AUDIT_ACE_TYPE	2
 *	SYSTEM_ALARM		0x03	ACE4_SYSTEM_ALARM_ACE_TYPE	3
 *	0x11-0x13 (label, resource attribute, scoped policy) in a SACL:
 *				not shown; they and any other non-audit,
 *				non-alarm entry are kept when the SACL is set
 *	any other type		the ACL is not returned: -EOPNOTSUPP
 *	flag
 *	OBJECT_INHERIT		0x01	ACE4_FILE_INHERIT_ACE		0x01
 *	CONTAINER_INHERIT	0x02	ACE4_DIRECTORY_INHERIT_ACE	0x02
 *	NO_PROPAGATE_INHERIT	0x04	ACE4_NO_PROPAGATE_INHERIT_ACE	0x04
 *	INHERIT_ONLY		0x08	ACE4_INHERIT_ONLY_ACE		0x08
 *	INHERITED		0x10	ACE4_INHERITED_ACE		0x80
 *	SUCCESSFUL_ACCESS	0x40	ACE4_SUCCESSFUL_ACCESS_ACE_FLAG	0x10
 *	FAILED_ACCESS		0x80	ACE4_FAILED_ACCESS_ACE_FLAG	0x20
 *	(none)				ACE4_IDENTIFIER_GROUP		0x40
 *	0x20 is not defined; an ACE with it is refused.  A SID does not say
 *	whether it names a group, so ACE4_IDENTIFIER_GROUP is never set and is
 *	ignored when set.  RFC 8881 6.4.3.2 keeps ACE4_INHERITED_ACE out of
 *	the acl attribute, so it is shown in dacl and sacl only.
 *	mask
 *	bits 0-2 and 5-8 and 16-20 have the same meaning in both and pass
 *	unchanged: the file rights of [MS-SMB2] 2.2.13.1.1 and the standard
 *	rights of [MS-DTYP] 2.4.3 against ACE4_READ_DATA ... ACE4_SYNCHRONIZE.
 *	FILE_READ_EA 0x8 and FILE_WRITE_EA 0x10 have the values of
 *	ACE4_READ_NAMED_ATTRS and ACE4_WRITE_NAMED_ATTRS but not their
 *	meaning: they guard extended attributes, while what NFSv4 calls named
 *	attributes are like alternate data streams, which Windows guards with
 *	FILE_READ_DATA and FILE_WRITE_DATA.  They are shown as
 *	ACE4_READ_EXT_ATTRS 0x200000 and ACE4_WRITE_EXT_ATTRS 0x400000 of
 *	draft-ietf-nfsv4-acls-update-06 section 8.3.1, and written back as
 *	the EA rights.  ACE4_READ/WRITE_NAMED_ATTRS have no right of their own
 *	in a descriptor and are dropped when an ACL is set: an ACL with
 *	READ_DATA already gives the streams.
 *	GENERIC_READ/WRITE/EXECUTE/ALL are expanded into the file rights
 *	they stand for, as Windows does when it applies a descriptor.
 *	MAXIMUM_ALLOWED is dropped: [MS-DTYP] 2.4.3 says to ignore it here.
 *	ACCESS_SYSTEM_SECURITY and bits 9-15 and 21-23 have no NFSv4
 *	counterpart; the ACL is not returned rather than shown without them.
 *	ACE4_WRITE_RETENTION, ACE4_WRITE_RETENTION_HOLD and ACE4_SACL_ACCESS
 *	have no NT counterpart a DACL keeps (Windows drops 0x200000-0x800000
 *	and ACCESS_SYSTEM_SECURITY from a DACL), and are refused rather than
 *	stored where they would be lost.
 *	who
 *	S-1-1-0 (Everyone) is EVERYONE@.  Any other SID is the local id the
 *	user's struct ntsd_idmap gives for it, or else its string form,
 *	[MS-DTYP] 2.4.2.1.  An ACE names the owner by its
 *	SID and does not follow a change of owner, so the owner and group of
 *	the descriptor are never shown as OWNER@ and GROUP@.  When an ACL is
 *	set, OWNER@ and GROUP@ are written as the SIDs the descriptor holds
 *	at that moment.  CREATOR OWNER (S-1-3-0) is a SID like any other.
 *	acl flag ([MS-DTYP] 2.4.6 Control, RFC 8881 6.4.3.2)
 *	DACL: DI, PD, DD	ACL4_AUTO_INHERIT, ACL4_PROTECTED, ACL4_DEFAULTED
 *	SACL: SI, PS, SD	the same
 *
 * A descriptor without a DACL, or with a null one, grants everything to
 * everyone ([MS-DTYP] 2.4.6), and is shown as such.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/hex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/overflow.h>
#include <linux/nfs4.h>

#include "smbacl.h"
#include "smb_nfs4acl.h"

/* [MS-DTYP] 2.4.6: Revision, and the Control bits by their position. */
#define NTSD_REVISION		1
#define NTSD_DACL_PRESENT	0x0004	/* DP */
#define NTSD_DACL_DEFAULTED	0x0008	/* DD */
#define NTSD_SACL_PRESENT	0x0010	/* SP */
#define NTSD_SACL_DEFAULTED	0x0020	/* SD */
#define NTSD_DACL_AUTO_INHERITED 0x0400	/* DI */
#define NTSD_SACL_AUTO_INHERITED 0x0800	/* SI */
#define NTSD_DACL_PROTECTED	0x1000	/* PD */
#define NTSD_SACL_PROTECTED	0x2000	/* PS */
#define NTSD_SELF_RELATIVE	0x8000	/* SR */

/* [MS-DTYP] 2.4.5: AclRevision */
#define NTSD_ACL_REVISION	0x02
#define NTSD_ACL_REVISION_DS	0x04

/* [MS-DTYP] 2.4.2.2: Revision */
#define NTSD_SID_REVISION	1

/* [MS-DTYP] 2.4.3 */
#define NTSD_MAXIMUM_ALLOWED		0x02000000
#define NTSD_GENERIC_ALL		0x10000000
#define NTSD_GENERIC_EXECUTE		0x20000000
#define NTSD_GENERIC_WRITE		0x40000000
#define NTSD_GENERIC_READ		0x80000000

/*
 * What the generic rights stand for on a file, from "File Security and
 * Access Rights" and "File Access Rights Constants" in the Win32
 * documentation; [MS-DTYP] 2.4.3 leaves the mapping to the object.
 */
#define NTSD_FILE_GENERIC_READ	(NFS4_ACE_READ_DATA | NFS4_ACE_READ_NAMED_ATTRS | \
				 NFS4_ACE_READ_ATTRIBUTES | NFS4_ACE_READ_ACL | \
				 NFS4_ACE_SYNCHRONIZE)
#define NTSD_FILE_GENERIC_WRITE	(NFS4_ACE_WRITE_DATA | NFS4_ACE_APPEND_DATA | \
				 NFS4_ACE_WRITE_NAMED_ATTRS | \
				 NFS4_ACE_WRITE_ATTRIBUTES | NFS4_ACE_READ_ACL | \
				 NFS4_ACE_SYNCHRONIZE)
#define NTSD_FILE_GENERIC_EXECUTE (NFS4_ACE_EXECUTE | NFS4_ACE_READ_ATTRIBUTES | \
				 NFS4_ACE_READ_ACL | NFS4_ACE_SYNCHRONIZE)
#define NTSD_FILE_ALL_ACCESS	NFS4_ACE_MASK_ALL	/* 0x1f01ff */

/* [MS-SMB2] 2.2.13.1.1 */
#define NTSD_FILE_READ_EA	0x00000008U
#define NTSD_FILE_WRITE_EA	0x00000010U

/* draft-ietf-nfsv4-acls-update-06 8.3.1 */
#define NTSD_ACE4_READ_EXT_ATTRS	0x00200000U
#define NTSD_ACE4_WRITE_EXT_ATTRS	0x00400000U

/* The NFSv4 bits with the values of the EA rights, as u32 */
#define NTSD_NAMED_ATTRS	((u32)(NFS4_ACE_READ_NAMED_ATTRS | \
				       NFS4_ACE_WRITE_NAMED_ATTRS))

/* What an NFSv4 mask may hold here, see above. */
#define NTSD_NFS4_MASK		(((u32)NFS4_ACE_MASK_ALL & ~NTSD_NAMED_ATTRS) | \
				 NTSD_ACE4_READ_EXT_ATTRS | \
				 NTSD_ACE4_WRITE_EXT_ATTRS)

#define NTSD_ACE_FLAGS		(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | \
				 NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE | \
				 INHERITED_ACE | SUCCESSFUL_ACCESS_ACE_FLAG | \
				 FAILED_ACCESS_ACE_FLAG)
#define NTSD_INHERIT_FLAGS	(OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | \
				 NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE)

#define NTSD_SID_LEN(n)		(CIFS_SID_BASE_SIZE + (n) * sizeof(__le32))
#define NTSD_ACE_HDR_LEN	offsetof(struct smb_ace, sid)
/* "S-1-" "0x" 12 hex digits, then "-" and up to 10 digits for each. */
#define NTSD_SID_STR_MAX	(4 + 14 + SID_MAX_SUB_AUTHORITIES * 11)

struct ntsd_view {
	u16 control;
	u8 sbz1;
	const struct smb_sid *owner, *group;
	size_t owner_len, group_len;
	const struct smb_acl *dacl, *sacl;	/* NULL if absent or null */
};

/* The length of a SID that fits in @len, or 0. */
static size_t ntsd_sid_len(const void *p, size_t len)
{
	const struct smb_sid *sid = p;
	size_t n;

	if (len < CIFS_SID_BASE_SIZE || sid->revision != NTSD_SID_REVISION ||
	    !sid->num_subauth || sid->num_subauth > SID_MAX_SUB_AUTHORITIES)
		return 0;
	n = NTSD_SID_LEN(sid->num_subauth);
	return n <= len ? n : 0;
}

static int ntsd_find_sid(const u8 *sd, size_t len, u32 off,
			 const struct smb_sid **sid, size_t *sid_len)
{
	*sid = NULL;
	*sid_len = 0;
	if (!off)
		return 0;
	if (off < sizeof(struct smb_ntsd) || off >= len)
		return -EIO;
	*sid_len = ntsd_sid_len(sd + off, len - off);
	if (!*sid_len)
		return -EIO;
	*sid = (const struct smb_sid *)(sd + off);
	return 0;
}

/*
 * Check the ACL at @off and every ACE header in it.  The SID of an ACE is
 * checked where the ACE is used, since not every type has it in one place.
 */
static int ntsd_find_acl(const u8 *sd, size_t len, u32 off,
			 const struct smb_acl **aclp)
{
	const struct smb_acl *acl;
	const u8 *p, *end;
	u16 size, i, count;
	u8 rev;

	*aclp = NULL;
	if (!off)
		return 0;	/* a null ACL */
	if (off < sizeof(struct smb_ntsd) || off > len ||
	    len - off < sizeof(*acl))
		return -EIO;
	acl = (const struct smb_acl *)(sd + off);
	rev = le16_to_cpu(acl->revision) & 0xff;
	size = le16_to_cpu(acl->size);
	count = le16_to_cpu(acl->num_aces);
	if ((rev != NTSD_ACL_REVISION && rev != NTSD_ACL_REVISION_DS) ||
	    size < sizeof(*acl) || size > len - off)
		return -EIO;
	p = (const u8 *)(acl + 1);
	end = (const u8 *)acl + size;
	for (i = 0; i < count; i++) {
		u16 ace_size;

		if (end - p < NTSD_ACE_HDR_LEN)
			return -EIO;
		ace_size = le16_to_cpu(((const struct smb_ace *)p)->size);
		if (ace_size < NTSD_ACE_HDR_LEN || ace_size > end - p)
			return -EIO;
		p += ace_size;
	}
	*aclp = acl;
	return 0;
}

static int ntsd_parse(const void *buf, size_t len, struct ntsd_view *v)
{
	const struct smb_ntsd *sd = buf;
	u16 rev;
	int err;

	memset(v, 0, sizeof(*v));
	if (len < sizeof(*sd))
		return -EIO;
	rev = le16_to_cpu(sd->revision);
	v->control = le16_to_cpu(sd->type);
	v->sbz1 = rev >> 8;
	if ((rev & 0xff) != NTSD_REVISION || !(v->control & NTSD_SELF_RELATIVE))
		return -EIO;
	err = ntsd_find_sid(buf, len, le32_to_cpu(sd->osidoffset),
			    &v->owner, &v->owner_len);
	if (!err)
		err = ntsd_find_sid(buf, len, le32_to_cpu(sd->gsidoffset),
				    &v->group, &v->group_len);
	/* An offset without its present bit is not looked at. */
	if (!err && (v->control & NTSD_DACL_PRESENT))
		err = ntsd_find_acl(buf, len, le32_to_cpu(sd->dacloffset),
				    &v->dacl);
	if (!err && (v->control & NTSD_SACL_PRESENT))
		err = ntsd_find_acl(buf, len, le32_to_cpu(sd->sacloffset),
				    &v->sacl);
	return err;
}

static int ntsd_sid_to_str(const struct smb_sid *sid, char *buf)
{
	u64 auth = 0;
	int i, n;

	for (i = 0; i < NUM_AUTHS; i++)
		auth = auth << 8 | sid->authority[i];
	/* [MS-DTYP] 2.4.2.1: hexadecimal from 2^32 on */
	if (auth >> 32)
		n = sprintf(buf, "S-1-0x%012llX", auth);
	else
		n = sprintf(buf, "S-1-%llu", auth);
	for (i = 0; i < sid->num_subauth; i++)
		n += sprintf(buf + n, "-%u", le32_to_cpu(sid->sub_auth[i]));
	return n;
}

/* [MS-DTYP] 2.4.2.1: 1*10DIGIT, no leading "0", and within 32 bits. */
static int ntsd_parse_dec(const char **pp, const char *end, u32 *val)
{
	const char *p = *pp;
	u64 v = 0;
	int n = 0;

	while (p < end && *p >= '0' && *p <= '9') {
		if (n && v == 0)
			return -EINVAL;
		v = v * 10 + (*p++ - '0');
		if (++n > 10 || v > U32_MAX)
			return -EINVAL;
	}
	if (!n)
		return -EINVAL;
	*val = v;
	*pp = p;
	return 0;
}

static int ntsd_str_to_sid(const char *s, u32 len, struct smb_sid *sid)
{
	const char *p = s, *end = s + len;
	u64 auth;
	u32 v;
	int i;

	if (len < 4 || memcmp(p, "S-1-", 4))
		return -EINVAL;
	p += 4;
	if (end - p > 2 && p[0] == '0' && p[1] == 'x') {
		/* "0x" 12HEXDIG, used only from 2^32 on */
		p += 2;
		auth = 0;
		for (i = 0; i < 12; i++, p++) {
			int d = p < end ? hex_to_bin(*p) : -1;

			if (d < 0)
				return -EINVAL;
			auth = auth << 4 | d;
		}
		if (!(auth >> 32))
			return -EINVAL;
	} else {
		if (ntsd_parse_dec(&p, end, &v))
			return -EINVAL;
		auth = v;
	}
	memset(sid, 0, sizeof(*sid));
	sid->revision = NTSD_SID_REVISION;
	for (i = NUM_AUTHS - 1; i >= 0; i--, auth >>= 8)
		sid->authority[i] = auth & 0xff;
	/* 1*SubAuthority, at most 15 ([MS-DTYP] 2.4.2.2) */
	while (p < end) {
		if (*p++ != '-' || sid->num_subauth == SID_MAX_SUB_AUTHORITIES ||
		    ntsd_parse_dec(&p, end, &v))
			return -EINVAL;
		sid->sub_auth[sid->num_subauth++] = cpu_to_le32(v);
	}
	return sid->num_subauth ? 0 : -EINVAL;
}

/* S-1-1-0, [MS-DTYP] 2.4.2.4 */
static const struct smb_sid ntsd_everyone = {
	.revision = NTSD_SID_REVISION,
	.num_subauth = 1,
	.authority = { 0, 0, 0, 0, 0, 1 },
};

static bool ntsd_sid_equal(const struct smb_sid *a, const struct smb_sid *b)
{
	return a->num_subauth == b->num_subauth &&
	       !memcmp(a, b, NTSD_SID_LEN(a->num_subauth));
}

/*
 * Convert one ACE.  Return 1 if it is shown, 0 if it is left out, or an
 * error.  With @out NULL only count: *@str_len grows by the name it needs.
 */
static int ntsd_ace_to_nfs4(const struct smb_ace *ace, enum nfs4_acl_type type,
			    const struct ntsd_idmap *map,
			    struct nfs4_ace *out, char **strs, size_t *str_len)
{
	size_t ace_size = le16_to_cpu(ace->size);
	const struct smb_sid *sid = &ace->sid;
	u32 nt_mask = le32_to_cpu(ace->access_req);
	u32 mask, flag = 0;
	char buf[NTSD_SID_STR_MAX + 1];
	int n;

	switch (ace->type) {
	case ACCESS_ALLOWED_ACE_TYPE:
	case ACCESS_DENIED_ACE_TYPE:
		if (type == NFS4ACL_SACL)
			return -EOPNOTSUPP;
		break;
	case SYSTEM_AUDIT_ACE_TYPE:
	case SYSTEM_ALARM_ACE_TYPE:
		if (type != NFS4ACL_SACL)
			return -EOPNOTSUPP;
		break;
	case SYSTEM_MANDATORY_LABEL_ACE_TYPE:
	case SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE:
	case SYSTEM_SCOPED_POLICY_ID_ACE_TYPE:
		/* Not access control; kept by ntsd_from_nfs4_acl(). */
		if (type == NFS4ACL_SACL)
			return 0;
		return -EOPNOTSUPP;
	default:
		return -EOPNOTSUPP;
	}

	if (!ntsd_sid_len(sid, ace_size - NTSD_ACE_HDR_LEN))
		return -EIO;
	if (ace->flags & ~NTSD_ACE_FLAGS)
		return -EOPNOTSUPP;
	flag = ace->flags & NTSD_INHERIT_FLAGS;
	if ((ace->flags & INHERITED_ACE) && type != NFS4ACL_ACL)
		flag |= NFS4_ACE_INHERITED_ACE;
	if (ace->flags & SUCCESSFUL_ACCESS_ACE_FLAG)
		flag |= NFS4_ACE_SUCCESSFUL_ACCESS_ACE_FLAG;
	if (ace->flags & FAILED_ACCESS_ACE_FLAG)
		flag |= NFS4_ACE_FAILED_ACCESS_ACE_FLAG;

	mask = nt_mask & ~(NTSD_GENERIC_ALL | NTSD_GENERIC_EXECUTE |
			   NTSD_GENERIC_WRITE | NTSD_GENERIC_READ |
			   NTSD_MAXIMUM_ALLOWED);
	if (nt_mask & NTSD_GENERIC_READ)
		mask |= NTSD_FILE_GENERIC_READ;
	if (nt_mask & NTSD_GENERIC_WRITE)
		mask |= NTSD_FILE_GENERIC_WRITE;
	if (nt_mask & NTSD_GENERIC_EXECUTE)
		mask |= NTSD_FILE_GENERIC_EXECUTE;
	if (nt_mask & NTSD_GENERIC_ALL)
		mask |= NTSD_FILE_ALL_ACCESS;
	if (mask & ~NFS4_ACE_MASK_ALL)
		return -EOPNOTSUPP;
	/* The EA rights, see above, also where the generic rights gave them. */
	if (mask & NTSD_FILE_READ_EA)
		mask |= NTSD_ACE4_READ_EXT_ATTRS;
	if (mask & NTSD_FILE_WRITE_EA)
		mask |= NTSD_ACE4_WRITE_EXT_ATTRS;
	mask &= ~(NTSD_FILE_READ_EA | NTSD_FILE_WRITE_EA);

	/* Room for the string is counted even where the id will be found. */
	if (ntsd_sid_equal(sid, &ntsd_everyone)) {
		n = 0;
	} else {
		n = ntsd_sid_to_str(sid, buf);
		*str_len += n;
	}
	if (!out)
		return 1;

	out->type = ace->type;	/* the same values, see above */
	out->flag = flag;
	out->access_mask = mask;
	if (n && map) {
		int err = map->sid_to_id(map->data, sid, out);

		if (!err)
			return 1;
		if (err != -ENOENT)
			return err;
		out->flag = flag;
	}
	if (!n) {
		out->whotype = NFS4_ACL_WHO_EVERYONE;
		out->who_uid = INVALID_UID;
	} else {
		out->whotype = NFS4_ACL_WHO_STRING;
		out->who_str = memcpy(*strs, buf, n);
		out->who_strlen = n;
		*strs += n;
	}
	return 1;
}

/**
 * ntsd_to_nfs4_acl - show a security descriptor as an NFSv4 ACL
 * @sd: a self-relative security descriptor, as read from disk
 * @sd_len: its length
 * @type: NFS4ACL_ACL or NFS4ACL_DACL for the DACL, NFS4ACL_SACL for the SACL
 * @map: how SIDs become local ids, or NULL
 *
 * Return: an ACL from kvmalloc(), as ->get_nfs4_acl returns it; -EIO if the
 * descriptor is malformed, -EOPNOTSUPP if it has what NFSv4 cannot say.
 */
struct nfs4_acl *ntsd_to_nfs4_acl(const void *sd, size_t sd_len,
				  enum nfs4_acl_type type,
				  const struct ntsd_idmap *map)
{
	const struct smb_acl *nt;
	struct ntsd_view v;
	struct nfs4_acl *acl;
	const u8 *p;
	char *strs;
	size_t str_len = 0;
	u32 i, count, naces = 0;
	int err;

	err = ntsd_parse(sd, sd_len, &v);
	if (err)
		return ERR_PTR(err);
	nt = type == NFS4ACL_SACL ? v.sacl : v.dacl;

	if (!nt) {
		/* No DACL grants everything; no SACL audits nothing. */
		naces = type == NFS4ACL_SACL ? 0 : 1;
		count = 0;
	} else {
		count = le16_to_cpu(nt->num_aces);
		p = (const u8 *)(nt + 1);
		for (i = 0; i < count; i++) {
			const struct smb_ace *ace = (const void *)p;

			err = ntsd_ace_to_nfs4(ace, type, map, NULL, NULL,
					       &str_len);
			if (err < 0)
				return ERR_PTR(err);
			naces += err;
			p += le16_to_cpu(ace->size);
		}
	}

	acl = kvmalloc(size_add(struct_size(acl, aces, naces), str_len),
		       GFP_NOFS);
	if (!acl)
		return ERR_PTR(-ENOMEM);
	acl->naces = naces;
	acl->flag = 0;
	if (type == NFS4ACL_DACL) {
		if (v.control & NTSD_DACL_AUTO_INHERITED)
			acl->flag |= NFS4_ACL_AUTO_INHERIT;
		if (v.control & NTSD_DACL_PROTECTED)
			acl->flag |= NFS4_ACL_PROTECTED;
		if (v.control & NTSD_DACL_DEFAULTED)
			acl->flag |= NFS4_ACL_DEFAULTED;
	} else if (type == NFS4ACL_SACL) {
		if (v.control & NTSD_SACL_AUTO_INHERITED)
			acl->flag |= NFS4_ACL_AUTO_INHERIT;
		if (v.control & NTSD_SACL_PROTECTED)
			acl->flag |= NFS4_ACL_PROTECTED;
		if (v.control & NTSD_SACL_DEFAULTED)
			acl->flag |= NFS4_ACL_DEFAULTED;
	}

	if (!nt) {
		if (naces) {
			acl->aces[0].type = NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE;
			acl->aces[0].flag = 0;
			acl->aces[0].access_mask = NTSD_NFS4_MASK;
			acl->aces[0].whotype = NFS4_ACL_WHO_EVERYONE;
			acl->aces[0].who_uid = INVALID_UID;
		}
		return acl;
	}

	strs = (char *)&acl->aces[naces];
	p = (const u8 *)(nt + 1);
	for (i = 0, naces = 0; i < count; i++) {
		const struct smb_ace *ace = (const void *)p;

		err = ntsd_ace_to_nfs4(ace, type, map, &acl->aces[naces],
				       &strs, &str_len);
		if (err < 0) {
			kvfree(acl);
			return ERR_PTR(err);
		}
		naces += err;
		p += le16_to_cpu(ace->size);
	}
	return acl;
}
EXPORT_SYMBOL_GPL(ntsd_to_nfs4_acl);

/* The NT rights of an NFSv4 mask, see the top of the file. */
static u32 ntsd_mask_to_nt(u32 mask)
{
	u32 nt = mask & (u32)NFS4_ACE_MASK_ALL & ~NTSD_NAMED_ATTRS;

	if (mask & NTSD_ACE4_READ_EXT_ATTRS)
		nt |= NTSD_FILE_READ_EA;
	if (mask & NTSD_ACE4_WRITE_EXT_ATTRS)
		nt |= NTSD_FILE_WRITE_EA;
	return nt;
}

/* The SID an ACE is to name, in @sid. */
static int ntsd_ace_sid(const struct nfs4_ace *ace, const struct ntsd_view *v,
			const struct ntsd_idmap *map, struct smb_sid *sid)
{
	switch (ace->whotype) {
	case NFS4_ACL_WHO_OWNER:
		if (!v->owner)
			return -EINVAL;
		memcpy(sid, v->owner, v->owner_len);
		return 0;
	case NFS4_ACL_WHO_GROUP:
		if (!v->group)
			return -EINVAL;
		memcpy(sid, v->group, v->group_len);
		return 0;
	case NFS4_ACL_WHO_EVERYONE:
		*sid = ntsd_everyone;
		return 0;
	case NFS4_ACL_WHO_STRING:
		return ntsd_str_to_sid(ace->who_str, ace->who_strlen, sid);
	case NFS4_ACL_WHO_NAMED:
		if (map)
			return map->id_to_sid(map->data, ace, sid);
		fallthrough;
	default:
		/* No SID is known for a local id. */
		return -EINVAL;
	}
}

/*
 * Setting the SACL replaces its audit and alarm entries.  The rest, label
 * and the like but also object and callback audits that cannot be shown,
 * is kept rather than lost to an ACL that never contained it.
 */
static bool ntsd_kept_in_sacl(const struct smb_ace *ace)
{
	return ace->type != SYSTEM_AUDIT_ACE_TYPE &&
	       ace->type != SYSTEM_ALARM_ACE_TYPE;
}

/*
 * Write the ACL built from @acl at @out, followed by the ACEs of @keep
 * that ntsd_kept_in_sacl() picks; or with @out NULL, only measure it.
 * With @out, *@len is the room there, as the measure found it.
 */
static int ntsd_build_acl(const struct nfs4_acl *acl, enum nfs4_acl_type type,
			  const struct ntsd_view *v, const struct smb_acl *keep,
			  const struct ntsd_idmap *map, u8 *out, size_t *len)
{
	size_t size = sizeof(struct smb_acl), room = out ? *len : 0;
	u16 count = 0;
	u32 i;
	int err;

	for (i = 0; i < acl->naces; i++) {
		const struct nfs4_ace *ace = &acl->aces[i];
		struct smb_sid sid;
		size_t ace_size;
		u8 flags;

		switch (ace->type) {
		case NFS4_ACE_ACCESS_ALLOWED_ACE_TYPE:
		case NFS4_ACE_ACCESS_DENIED_ACE_TYPE:
			if (type == NFS4ACL_SACL)
				return -EINVAL;
			break;
		case NFS4_ACE_SYSTEM_AUDIT_ACE_TYPE:
		case NFS4_ACE_SYSTEM_ALARM_ACE_TYPE:
			if (type != NFS4ACL_SACL)
				return -EINVAL;
			break;
		default:
			return -EINVAL;
		}
		if (ace->access_mask & ~(NTSD_NFS4_MASK | NTSD_NAMED_ATTRS))
			return -EINVAL;
		if (ace->flag & ~(NTSD_INHERIT_FLAGS | NFS4_ACE_INHERITED_ACE |
				  NFS4_ACE_SUCCESSFUL_ACCESS_ACE_FLAG |
				  NFS4_ACE_FAILED_ACCESS_ACE_FLAG |
				  NFS4_ACE_IDENTIFIER_GROUP))
			return -EINVAL;
		err = ntsd_ace_sid(ace, v, map, &sid);
		if (err)
			return err;
		ace_size = NTSD_ACE_HDR_LEN + NTSD_SID_LEN(sid.num_subauth);
		/* An id mapped to a longer SID than when measured. */
		if (out && ace_size > room - size)
			return -EAGAIN;
		if (out) {
			struct smb_ace *nt = (struct smb_ace *)(out + size);

			flags = ace->flag & NTSD_INHERIT_FLAGS;
			if (ace->flag & NFS4_ACE_INHERITED_ACE)
				flags |= INHERITED_ACE;
			if (ace->flag & NFS4_ACE_SUCCESSFUL_ACCESS_ACE_FLAG)
				flags |= SUCCESSFUL_ACCESS_ACE_FLAG;
			if (ace->flag & NFS4_ACE_FAILED_ACCESS_ACE_FLAG)
				flags |= FAILED_ACCESS_ACE_FLAG;
			nt->type = ace->type;
			nt->flags = flags;
			nt->size = cpu_to_le16(ace_size);
			nt->access_req = cpu_to_le32(ntsd_mask_to_nt(ace->access_mask));
			memcpy(&nt->sid, &sid, NTSD_SID_LEN(sid.num_subauth));
		}
		size += ace_size;
		/* AclSize and AceCount are 16 bits, [MS-DTYP] 2.4.5 */
		if (size > U16_MAX || ++count == 0)
			return -E2BIG;
	}

	if (keep) {
		const u8 *p = (const u8 *)(keep + 1);
		u16 n = le16_to_cpu(keep->num_aces);

		for (i = 0; i < n; i++) {
			const struct smb_ace *ace = (const void *)p;
			u16 ace_size = le16_to_cpu(ace->size);

			p += ace_size;
			if (!ntsd_kept_in_sacl(ace))
				continue;
			/* Pushed along by an id that mapped to a longer SID. */
			if (out && ace_size > room - size)
				return -EAGAIN;
			if (out)
				memcpy(out + size, ace, ace_size);
			size += ace_size;
			if (size > U16_MAX || ++count == 0)
				return -E2BIG;
		}
	}

	if (out) {
		struct smb_acl *nt = (struct smb_acl *)out;

		nt->revision = cpu_to_le16(NTSD_ACL_REVISION);
		nt->size = cpu_to_le16(size);
		nt->num_aces = cpu_to_le16(count);
		nt->reserved = 0;
	}
	*len = size;
	return 0;
}

/**
 * ntsd_from_nfs4_acl - make a security descriptor with an NFSv4 ACL in it
 * @old_sd: the descriptor now in force, or NULL
 * @old_len: its length
 * @type: NFS4ACL_ACL or NFS4ACL_DACL to replace the DACL, NFS4ACL_SACL to
 *	replace the audit and alarm entries of the SACL
 * @acl: the ACL
 * @map: how local ids become SIDs, or NULL
 * @sd_len: the length of the result
 *
 * The owner, group and the other ACL are kept from @old_sd.
 *
 * Return: a self-relative descriptor from kmalloc(), or an ERR_PTR.
 */
void *ntsd_from_nfs4_acl(const void *old_sd, size_t old_len,
			 enum nfs4_acl_type type, const struct nfs4_acl *acl,
			 const struct ntsd_idmap *map, size_t *sd_len)
{
	bool sacl = type == NFS4ACL_SACL;
	const struct smb_acl *other;
	struct smb_ntsd *sd;
	struct ntsd_view v;
	size_t new_len, other_len, len, off;
	u16 control, present, mine;
	u8 *buf;
	int err;

	if (old_sd) {
		err = ntsd_parse(old_sd, old_len, &v);
		if (err)
			return ERR_PTR(err);
	} else {
		memset(&v, 0, sizeof(v));
	}

	err = ntsd_build_acl(acl, type, &v, sacl ? v.sacl : NULL, map, NULL,
			     &new_len);
	if (err)
		return ERR_PTR(err);
	other = sacl ? v.dacl : v.sacl;
	other_len = other ? le16_to_cpu(other->size) : 0;

	len = sizeof(*sd) + v.owner_len + v.group_len + new_len + other_len;
	buf = kzalloc(len, GFP_NOFS);
	if (!buf)
		return ERR_PTR(-ENOMEM);
	sd = (struct smb_ntsd *)buf;
	off = sizeof(*sd);

	if (v.owner) {
		memcpy(buf + off, v.owner, v.owner_len);
		sd->osidoffset = cpu_to_le32(off);
		off += v.owner_len;
	}
	if (v.group) {
		memcpy(buf + off, v.group, v.group_len);
		sd->gsidoffset = cpu_to_le32(off);
		off += v.group_len;
	}
	if (other) {
		memcpy(buf + off, other, other_len);
		if (sacl)
			sd->dacloffset = cpu_to_le32(off);
		else
			sd->sacloffset = cpu_to_le32(off);
		off += other_len;
	}
	/* The ids are mapped again: the answer may have changed. */
	err = ntsd_build_acl(acl, type, &v, sacl ? v.sacl : NULL, map,
			     buf + off, &new_len);
	if (err) {
		kfree(buf);
		return ERR_PTR(err);
	}
	if (sacl)
		sd->sacloffset = cpu_to_le32(off);
	else
		sd->dacloffset = cpu_to_le32(off);

	if (sacl) {
		present = NTSD_SACL_PRESENT;
		mine = NTSD_SACL_AUTO_INHERITED | NTSD_SACL_PROTECTED |
		       NTSD_SACL_DEFAULTED;
	} else {
		present = NTSD_DACL_PRESENT;
		mine = NTSD_DACL_AUTO_INHERITED | NTSD_DACL_PROTECTED |
		       NTSD_DACL_DEFAULTED;
	}
	control = v.control | NTSD_SELF_RELATIVE | present;
	if (type == NFS4ACL_ACL) {
		/* The acl attribute has no flag: it is no longer a default. */
		control &= ~NTSD_DACL_DEFAULTED;
	} else {
		control &= ~mine;
		if (acl->flag & NFS4_ACL_AUTO_INHERIT)
			control |= mine & (NTSD_DACL_AUTO_INHERITED |
					   NTSD_SACL_AUTO_INHERITED);
		if (acl->flag & NFS4_ACL_PROTECTED)
			control |= mine & (NTSD_DACL_PROTECTED |
					   NTSD_SACL_PROTECTED);
		if (acl->flag & NFS4_ACL_DEFAULTED)
			control |= mine & (NTSD_DACL_DEFAULTED |
					   NTSD_SACL_DEFAULTED);
	}
	/* A null DACL or SACL that is kept stays present at offset 0. */
	sd->revision = cpu_to_le16(NTSD_REVISION | v.sbz1 << 8);
	sd->type = cpu_to_le16(control);
	*sd_len = len;
	return buf;
}
EXPORT_SYMBOL_GPL(ntsd_from_nfs4_acl);

MODULE_DESCRIPTION("Security descriptors as NFSv4 ACLs");
MODULE_LICENSE("GPL");
