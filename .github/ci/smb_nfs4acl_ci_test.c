// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * CI only: ntsd_from_nfs4_acl() with an id map whose answer grows between
 * the measuring and the writing pass, with a label kept in the SACL after
 * the audit entry.  Built into fs/smb/common by the nfs-ci workflow.
 */
#include <kunit/test.h>
#include <linux/slab.h>
#include "smbacl.h"
#include "smb_nfs4acl.h"

static int calls;

/* S-1-5-32 on the first call, S-1-5-21-1-2-3 after. */
static int ci_id_to_sid(void *data, const struct nfs4_ace *ace,
			struct smb_sid *sid)
{
	int i, n = calls++ ? 4 : 1;

	memset(sid, 0, sizeof(*sid));
	sid->revision = 1;
	sid->num_subauth = n;
	sid->authority[5] = 5;
	sid->sub_auth[0] = cpu_to_le32(n == 1 ? 32 : 21);
	for (i = 1; i < n; i++)
		sid->sub_auth[i] = cpu_to_le32(i);
	return 0;
}

static void ci_grow(struct kunit *test)
{
	/* header, SACL with one mandatory label ACE (S-1-16-8192) */
	static const u8 old[] = {
		1, 0, 0x10, 0x80,		/* rev 1, SELF_RELATIVE|SACL_PRESENT */
		0, 0, 0, 0, 0, 0, 0, 0,		/* no owner, no group */
		20, 0, 0, 0,			/* SACL at 20 */
		0, 0, 0, 0,			/* no DACL */
		2, 0, 28, 0, 1, 0, 0, 0,	/* ACL rev 2, size 28, 1 ACE */
		0x11, 0, 20, 0, 1, 0, 0, 0,	/* label, size 20, NO_WRITE_UP */
		1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0,
	};
	struct ntsd_idmap map = { .id_to_sid = ci_id_to_sid };
	struct nfs4_acl *acl;
	size_t len;
	void *sd;

	acl = kunit_kzalloc(test, struct_size(acl, aces, 1), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, acl);
	acl->naces = 1;
	acl->aces[0].type = NFS4_ACE_SYSTEM_AUDIT_ACE_TYPE;
	acl->aces[0].flag = NFS4_ACE_SUCCESSFUL_ACCESS_ACE_FLAG;
	acl->aces[0].access_mask = NFS4_ACE_READ_DATA;
	acl->aces[0].whotype = NFS4_ACL_WHO_NAMED;
	acl->aces[0].who_uid = GLOBAL_ROOT_UID;
	calls = 0;
	sd = ntsd_from_nfs4_acl(old, sizeof(old), NFS4ACL_SACL, acl, &map,
				&len);
	/* The longer SID no longer fits: refused, nothing written past. */
	KUNIT_EXPECT_EQ(test, PTR_ERR_OR_ZERO(sd), -EAGAIN);
	if (!IS_ERR(sd))
		kfree(sd);
}

static struct kunit_case ci_cases[] = {
	KUNIT_CASE(ci_grow),
	{}
};

static struct kunit_suite ci_suite = {
	.name = "smb_nfs4acl_ci",
	.test_cases = ci_cases,
};
kunit_test_suite(ci_suite);
