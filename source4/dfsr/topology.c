/* Find inbound MS-FRS2 subscriptions of the local DC. SPDX-License-Identifier:
 * GPL-3.0-or-later */
#include "includes.h"
#include <ldb.h>
#include "libcli/security/security.h"
#include "dsdb/common/util.h"
#include "dsdb/samdb/samdb.h"
#include "librpc/gen_ndr/ndr_drsblobs.h"
#include "dfsr/client.h"

static NTSTATUS lookup(TALLOC_CTX *ctx,
		       struct ldb_context *db,
		       struct ldb_dn *dn,
		       const char *object_class,
		       struct ldb_message **message)
{
	struct ldb_result *res = NULL;
	int rc;
	*message = NULL;
	if (dn == NULL) {
		return NT_STATUS_OK;
	}
	rc = ldb_search(db,
			ctx,
			&res,
			dn,
			LDB_SCOPE_BASE,
			NULL,
			"(objectClass=%s)",
			object_class);
	if (rc == LDB_ERR_NO_SUCH_OBJECT) {
		return NT_STATUS_OK;
	}
	if (rc != LDB_SUCCESS || res->count > 1) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	if (res->count == 1) {
		*message = res->msgs[0];
	}
	return NT_STATUS_OK;
}

static bool attribute_matches(const struct ldb_message *m,
			      const char *name,
			      const struct ldb_val *wanted)
{
	const struct ldb_val *value = ldb_msg_find_ldb_val(m, name);
	return value != NULL && data_blob_cmp(value, wanted) == 0;
}

static NTSTATUS target_schedule(struct dfsr_target *t,
				const struct ldb_message *group,
				const struct ldb_message *link,
				bool sysvol)
{
	const struct ldb_message *owner = link;
	const struct ldb_val *v = ldb_msg_find_ldb_val(
		link, sysvol ? "schedule" : "msDFSR-Schedule");
	size_t i;
	if (sysvol && v != NULL) {
		struct schedule week = {0};
		enum ndr_err_code e = ndr_pull_struct_blob_all(
			v, t, &week, (ndr_pull_flags_fn_t)ndr_pull_schedule);
		if (!NDR_ERR_CODE_IS_SUCCESS(e)) {
			return ndr_map_error2ntstatus(e);
		}
		if (week.numberOfSchedules && week.dataArray) {
			for (i = 0; i < ARRAY_SIZE(t->quarters); i++) {
				t->quarters[i] = (week.dataArray[0]
							  .slots[i / 4] >>
						  (3 - i % 4)) &
						 1;
			}
			t->local_time = ldb_msg_find_attr_as_uint(
						group, "msDFSR-Options", 0) &
					1;
			return NT_STATUS_OK;
		}
		v = NULL;
	}
	if (v == NULL) {
		owner = group;
		v = ldb_msg_find_ldb_val(group, "msDFSR-Schedule");
	}
	t->local_time = ldb_msg_find_attr_as_uint(owner, "msDFSR-Options", 0) &
			1;
	if (v == NULL) {
		memset(t->quarters, 1, sizeof(t->quarters));
		return NT_STATUS_OK;
	}
	if (v->length != sizeof(t->quarters) / 2) {
		return NT_STATUS_INVALID_PARAMETER;
	}
	for (i = 0; i < ARRAY_SIZE(t->quarters); i++) {
		t->quarters[i] = (v->data[i / 2] >> (4 * (i % 2))) & 15;
	}
	return NT_STATUS_OK;
}

static NTSTATUS peer_account(TALLOC_CTX *ctx,
			     struct ldb_context *db,
			     const struct ldb_message *link,
			     struct ldb_dn *topology,
			     bool sysvol,
			     struct ldb_message **account)
{
	struct ldb_dn *source = ldb_msg_find_attr_as_dn(db,
							ctx,
							link,
							"fromServer");
	struct ldb_message *member = NULL;
	struct ldb_dn *ref = NULL;
	NTSTATUS status;
	*account = NULL;
	if (source == NULL) {
		return NT_STATUS_OK;
	}
	if (sysvol) {
		status = lookup(ctx, db, source, "nTDSDSA", &member);
		NT_STATUS_NOT_OK_RETURN(status);
		if (!member) {
			return NT_STATUS_OK;
		}
		status = lookup(ctx,
				db,
				ldb_dn_get_parent(ctx, source),
				"server",
				&member);
	} else {
		struct ldb_dn *parent = ldb_dn_get_parent(ctx, source);
		if (!parent || ldb_dn_compare(parent, topology) != 0) {
			return NT_STATUS_OK;
		}
		status = lookup(ctx, db, source, "msDFSR-Member", &member);
	}
	NT_STATUS_NOT_OK_RETURN(status);
	if (!member) {
		return NT_STATUS_OK;
	}
	ref = ldb_msg_find_attr_as_dn(db,
				      ctx,
				      member,
				      sysvol ? "serverReference"
					     : "msDFSR-ComputerReference");
	return lookup(ctx, db, ref, "computer", account);
}

static NTSTATUS add_subscription(TALLOC_CTX *ctx,
				 struct ldb_context *db,
				 struct ldb_dn *global,
				 struct ldb_dn *computer,
				 struct ldb_dn *ntds,
				 const struct ldb_message *sub,
				 struct dfsr_target **targets)
{
	struct ldb_message *subscriber = NULL, *member = NULL, *group = NULL,
			   *top = NULL;
	struct ldb_result *links = NULL, *contents = NULL;
	struct ldb_dn *member_dn, *account_dn, *group_dn, *contents_dn;
	const struct ldb_val *group_val = ldb_msg_find_ldb_val(
		sub, "msDFSR-ReplicationGroupGuid");
	const struct ldb_val *folder_val = ldb_msg_find_ldb_val(
		sub, "msDFSR-ContentSetGuid");
	const char *root = ldb_msg_find_attr_as_string(sub,
						       "msDFSR-RootPath",
						       NULL);
	struct GUID group_id, folder_id;
	bool sysvol;
	unsigned i;
	int rc;
	NTSTATUS status;

	if (!group_val || !folder_val || !root) {
		return NT_STATUS_OK;
	}
	status = lookup(ctx,
			db,
			ldb_dn_get_parent(ctx, sub->dn),
			"msDFSR-Subscriber",
			&subscriber);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!subscriber || !attribute_matches(subscriber,
					      "msDFSR-ReplicationGroupGuid",
					      group_val))
	{
		return NT_STATUS_OK;
	}
	member_dn = ldb_msg_find_attr_as_dn(db,
					    ctx,
					    subscriber,
					    "msDFSR-MemberReference");
	status = lookup(ctx, db, member_dn, "msDFSR-Member", &member);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!member) {
		return NT_STATUS_OK;
	}
	account_dn = ldb_msg_find_attr_as_dn(db,
					     ctx,
					     member,
					     "msDFSR-ComputerReference");
	if (!account_dn || ldb_dn_compare(account_dn, computer) != 0) {
		return NT_STATUS_OK;
	}
	status = lookup(ctx,
			db,
			ldb_dn_get_parent(ctx, member_dn),
			"msDFSR-Topology",
			&top);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!top) {
		return NT_STATUS_OK;
	}
	group_dn = ldb_dn_get_parent(ctx, top->dn);
	if (!group_dn ||
	    ldb_dn_compare(ldb_dn_get_parent(ctx, group_dn), global) != 0)
	{
		return NT_STATUS_OK;
	}
	status = lookup(ctx, db, group_dn, "msDFSR-ReplicationGroup", &group);
	NT_STATUS_NOT_OK_RETURN(status);
	if (!group || !attribute_matches(group, "objectGUID", group_val)) {
		return NT_STATUS_OK;
	}
	group_id = samdb_result_guid(group, "objectGUID");
	status = GUID_from_ndr_blob(folder_val, &folder_id);
	NT_STATUS_NOT_OK_RETURN(status);
	rc = ldb_search(db,
			ctx,
			&contents,
			group_dn,
			LDB_SCOPE_ONELEVEL,
			NULL,
			"(objectClass=msDFSR-Content)");
	if (rc != LDB_SUCCESS || contents->count != 1) {
		return rc == LDB_SUCCESS ? NT_STATUS_OK
					 : NT_STATUS_INTERNAL_DB_ERROR;
	}
	contents_dn = contents->msgs[0]->dn;
	rc = ldb_search(db,
			ctx,
			&contents,
			contents_dn,
			LDB_SCOPE_ONELEVEL,
			NULL,
			"(&(objectClass=msDFSR-ContentSet)(objectGUID=%s))",
			ldb_binary_encode(ctx, *folder_val));
	if (rc != LDB_SUCCESS || contents->count != 1) {
		return rc == LDB_SUCCESS ? NT_STATUS_OK
					 : NT_STATUS_INTERNAL_DB_ERROR;
	}
	sysvol = ldb_msg_find_attr_as_uint(group,
					   "msDFSR-ReplicationGroupType",
					   0) == 1;
	rc = ldb_search(db,
			ctx,
			&links,
			sysvol ? ntds : member_dn,
			LDB_SCOPE_ONELEVEL,
			NULL,
			"%s",
			sysvol ? "(&(objectClass=nTDSConnection)(!("
				 "enabledConnection=FALSE))(fromServer=*))"
			       : "(&(objectClass=msDFSR-Connection)(msDFSR-"
				 "Enabled=TRUE)(fromServer=*))");
	if (rc != LDB_SUCCESS) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	for (i = 0; i < links->count; i++) {
		struct ldb_message *account = NULL, *link = links->msgs[i];
		struct dfsr_target *t;
		struct dom_sid *sid;
		const char *server;
		status = peer_account(
			ctx, db, link, top->dn, sysvol, &account);
		NT_STATUS_NOT_OK_RETURN(status);
		if (!account || ldb_dn_compare(account->dn, computer) == 0) {
			continue;
		}
		server = ldb_msg_find_attr_as_string(account,
						     "dNSHostName",
						     NULL);
		sid = samdb_result_dom_sid(ctx, account, "objectSid");
		if (!server || !sid) {
			continue;
		}
		t = talloc_zero(ctx, struct dfsr_target);
		if (!t) {
			return NT_STATUS_NO_MEMORY;
		}
		t->root = root;
		t->group = group_id;
		t->folder = folder_id;
		t->connection = samdb_result_guid(link, "objectGUID");
		t->server = server;
		t->peer_sid = dom_sid_string(t, sid);
		if (!t->peer_sid) {
			return NT_STATUS_NO_MEMORY;
		}
		status = target_schedule(t, group, link, sysvol);
		NT_STATUS_NOT_OK_RETURN(status);
		t->next = *targets;
		*targets = t;
	}
	return NT_STATUS_OK;
}

NTSTATUS dfsr_discover(TALLOC_CTX *ctx,
		       struct ldb_context *db,
		       struct dfsr_target **targets)
{
	struct ldb_dn *computer = NULL, *local, *global, *ntds;
	struct ldb_result *subs = NULL;
	unsigned i;
	int rc = samdb_server_reference_dn(db, ctx, &computer);
	*targets = NULL;
	if (rc != LDB_SUCCESS) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	ntds = samdb_ntds_settings_dn(db, ctx);
	local = ldb_dn_copy(ctx, computer);
	global = ldb_dn_copy(ctx, ldb_get_default_basedn(db));
	if (!local || !global || !ntds ||
	    !ldb_dn_add_child_fmt(local, "CN=DFSR-LocalSettings") ||
	    !ldb_dn_add_child_fmt(global, "CN=DFSR-GlobalSettings,CN=System"))
	{
		return NT_STATUS_NO_MEMORY;
	}
	rc = ldb_search(
		db,
		ctx,
		&subs,
		local,
		LDB_SCOPE_SUBTREE,
		NULL,
		"(&(objectClass=msDFSR-Subscription)(msDFSR-Enabled=TRUE))");
	if (rc == LDB_ERR_NO_SUCH_OBJECT) {
		return NT_STATUS_OK;
	}
	if (rc != LDB_SUCCESS) {
		return NT_STATUS_INTERNAL_DB_ERROR;
	}
	for (i = 0; i < subs->count; i++) {
		NTSTATUS status = add_subscription(ctx,
						   db,
						   global,
						   computer,
						   ntds,
						   subs->msgs[i],
						   targets);
		NT_STATUS_NOT_OK_RETURN(status);
	}
	return NT_STATUS_OK;
}
