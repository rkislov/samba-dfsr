/*
   Unix SMB/CIFS implementation.
   Server for the MS-FRS2 replication transport.

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include "includes.h"
#include "auth/auth.h"
#include "dsdb/common/util.h"
#include "dsdb/samdb/samdb.h"
#include "lib/util/dlinklist.h"
#include "libcli/security/security.h"
#include "libcli/smb/smb_constants.h"
#include "libds/common/flags.h"
#include "libds/common/roles.h"
#include "librpc/gen_ndr/ndr_frstrans.h"
#include "librpc/gen_ndr/ndr_misc.h"
#include "librpc/gen_ndr/ndr_xattr.h"
#include "param/param.h"
#include "rpc_server/common/common.h"
#include "rpc_server/dcerpc_server.h"
#include "rpc_server/frstrans/journal.h"
#include "rpc_server/frstrans/staging.h"
#include "lib/util/tsort.h"
#include "lib/util/charset/charset.h"

#define FRSTRANS_STATE_MAGIC UINT64_C(0xb911b79ce22e4dd1)
#define FRSTRANS_GROUP_OTHER 0
#define FRSTRANS_GROUP_SYSVOL 1
#define FRSTRANS_POLL_INTERVAL 5

#define DCESRV_INTERFACE_FRSTRANS_BIND(context, iface) \
	dcesrv_interface_bind_require_privacy(context, iface)

#define DCESRV_INTERFACE_FRSTRANS_INIT_SERVER frstrans_init_server
static NTSTATUS frstrans_init_server(
	struct dcesrv_context *dce_ctx,
	const struct dcesrv_endpoint_server *ep_server);

/* Windows pipelines version requests while it is still receiving file
 * data from the previous round. Such a difference is speculative. */
struct frstrans_transfers {
	uint64_t epoch;
	size_t open;
};

struct frstrans_transfer_watch {
	struct frstrans_transfers *transfers;
};

static int frstrans_transfer_closed(struct frstrans_transfer_watch *watch)
{
	watch->transfers->open--;
	return 0;
}

struct frstrans_session {
	struct frstrans_session *prev, *next;
	struct GUID content_set;
	struct frstrans_Journal *journal;
	bool vector_pending;
	uint64_t probe;
	uint64_t probe_epoch;
	time_t last_probe_time;
	struct frstrans_transfers *transfers;
	struct frstrans_JournalVector *missing;
	enum frstrans_VersionRequestType request_type;
	uint32_t sequence;
	enum frstrans_VersionChangeType change_type;
	uint64_t last_generation;
};

struct frstrans_connection {
	struct frstrans_connection *prev, *next;
	struct GUID group_id;
	struct GUID connection_id;
	struct frstrans_session *sessions;
	uint64_t poll_id;
};

struct frstrans_state {
	struct frstrans_connection *connections;
	uint64_t next_poll_id;
};

struct frstrans_topology {
	struct ldb_context *samdb;
	struct ldb_dn *group_dn;
	struct ldb_dn *local_account_dn;
	struct ldb_dn *local_member_dn;
	struct ldb_dn *return_parent;
	struct ldb_dn *return_source;
	bool sysvol;
};

static struct ldb_message *frstrans_find_by_guid(
	TALLOC_CTX *mem_ctx,
	struct ldb_context *samdb,
	struct ldb_dn *base,
	enum ldb_scope scope,
	const char *object_class,
	const char * const *attrs,
	const struct GUID *guid)
{
	struct ldb_result *result = NULL;
	DATA_BLOB guid_blob;
	char *encoded = NULL;
	NTSTATUS status;
	int ret;

	status = GUID_to_ndr_blob(guid, mem_ctx, &guid_blob);
	if (!NT_STATUS_IS_OK(status)) {
		return NULL;
	}
	encoded = ldb_binary_encode(mem_ctx, guid_blob);
	if (encoded == NULL) {
		return NULL;
	}

	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 base,
			 scope,
			 attrs,
			 "(&(objectClass=%s)(objectGUID=%s))",
			 object_class,
			 encoded);
	if (ret != LDB_SUCCESS || result->count != 1) {
		return NULL;
	}
	return result->msgs[0];
}

static bool frstrans_partner_matches(
	TALLOC_CTX *mem_ctx,
	struct ldb_context *samdb,
	const struct auth_session_info *session_info,
	struct ldb_dn *partner_dn,
	bool sysvol)
{
	static const char *attrs[] = {"objectSid", "userAccountControl", NULL};
	struct ldb_result *result = NULL;
	const struct dom_sid *sid = NULL;
	const struct dom_sid *domain_sid = NULL;
	unsigned int flags;
	int ret;

	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 partner_dn,
			 LDB_SCOPE_BASE,
			 attrs,
			 "(objectClass=computer)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return false;
	}
	flags = ldb_msg_find_attr_as_uint(result->msgs[0], "userAccountControl", 0);
	if ((flags & (UF_WORKSTATION_TRUST_ACCOUNT | UF_SERVER_TRUST_ACCOUNT)) == 0 ||
	    (flags & UF_ACCOUNTDISABLE) != 0) {
		return false;
	}
	if (sysvol &&
	    (flags & (UF_SERVER_TRUST_ACCOUNT | UF_PARTIAL_SECRETS_ACCOUNT)) == 0) {
		return false;
	}
	sid = samdb_result_dom_sid(mem_ctx, result->msgs[0], "objectSid");
	if (sysvol) {
		domain_sid = samdb_domain_sid(samdb);
		if (sid == NULL || domain_sid == NULL ||
		    !dom_sid_in_domain(domain_sid, sid)) {
			return false;
		}
	}
	return sid != NULL &&
	       dom_sid_equal(sid,
			     &session_info->security_token->sids[PRIMARY_USER_SID_INDEX]);
}

static WERROR frstrans_check_sysvol_connection(
	TALLOC_CTX *mem_ctx,
	const struct auth_session_info *session_info,
	struct frstrans_topology *topology,
	struct ldb_dn *topology_dn,
	const struct GUID *connection_id)
{
	static const char *attrs[] = {"enabledConnection", "fromServer", NULL};
	static const char *dn_attrs[] = {"1.1", NULL};
	struct ldb_context *samdb = topology->samdb;
	struct ldb_message *connection = NULL;
	struct ldb_result *result = NULL;
	struct ldb_dn *local_ntds = NULL;
	struct ldb_dn *from_server = NULL;
	struct ldb_dn *inbound_ntds = NULL;
	struct ldb_dn *inbound_server = NULL;
	struct ldb_dn *inbound_account = NULL;
	char *account_filter = NULL;
	int ret;

	account_filter = ldb_binary_encode_string(
		mem_ctx, ldb_dn_get_linearized(topology->local_account_dn));
	W_ERROR_HAVE_NO_MEMORY(account_filter);
	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 topology_dn,
			 LDB_SCOPE_ONELEVEL,
			 dn_attrs,
			 "(&(objectClass=msDFSR-Member)(msDFSR-ComputerReference=%s))",
			 account_filter);
	if (ret != LDB_SUCCESS || result->count != 1) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology->local_member_dn = result->msgs[0]->dn;

	connection = frstrans_find_by_guid(mem_ctx,
					   samdb,
					   ldb_get_config_basedn(samdb),
					   LDB_SCOPE_SUBTREE,
					   "nTDSConnection",
					   attrs,
					   connection_id);
	if (connection == NULL ||
	    !ldb_msg_find_attr_as_bool(connection, "enabledConnection", true)) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}

	/*
	 * An NTDS inbound connection lives below the downstream DC's NTDS
	 * Settings object. Its fromServer value points to the upstream DC.
	 */
	local_ntds = samdb_ntds_settings_dn(samdb, mem_ctx);
	from_server = ldb_msg_find_attr_as_dn(samdb, mem_ctx, connection, "fromServer");
	inbound_ntds = ldb_dn_get_parent(mem_ctx, connection->dn);
	if (local_ntds == NULL || from_server == NULL || inbound_ntds == NULL ||
	    ldb_dn_compare(from_server, local_ntds) != 0 ||
	    ldb_dn_compare(inbound_ntds, local_ntds) == 0) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 inbound_ntds,
			 LDB_SCOPE_BASE,
			 dn_attrs,
			 "(objectClass=nTDSDSA)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	inbound_server = ldb_dn_get_parent(mem_ctx, inbound_ntds);
	if (inbound_server == NULL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	ret = samdb_reference_dn(samdb,
				 mem_ctx,
				 inbound_server,
				 "serverReference",
				 &inbound_account);
	if (ret != LDB_SUCCESS ||
	    !frstrans_partner_matches(mem_ctx, samdb, session_info, inbound_account, true)) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology->return_parent = local_ntds;
	topology->return_source = inbound_ntds;
	topology->sysvol = true;
	return WERR_OK;
}

static WERROR frstrans_check_connection(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	const struct GUID *group_id,
	const struct GUID *connection_id,
	struct frstrans_topology *topology)
{
	static const char *group_attrs[] = {"msDFSR-ReplicationGroupType", NULL};
	static const char *connection_attrs[] = {"msDFSR-Enabled", "fromServer", NULL};
	static const char *dn_attrs[] = {"1.1", NULL};
	static const char *member_attrs[] = {"msDFSR-ComputerReference", NULL};
	const struct auth_session_info *session_info = dcesrv_call_session_info(dce_call);
	struct loadparm_context *lp_ctx = dce_call->conn->dce_ctx->lp_ctx;
	const struct dcesrv_endpoint *endpoint = dce_call->conn->endpoint;
	struct ldb_dn *settings_dn = NULL;
	struct ldb_dn *topology_dn = NULL;
	struct ldb_dn *outbound_dn = NULL;
	struct ldb_dn *inbound_dn = NULL;
	struct ldb_dn *inbound_parent_dn = NULL;
	struct ldb_dn *outbound_parent_dn = NULL;
	struct ldb_dn *partner_dn = NULL;
	struct ldb_message *group = NULL;
	struct ldb_message *connection = NULL;
	struct ldb_result *result = NULL;
	enum dcerpc_AuthType auth_type;
	unsigned int group_type;
	int ret;

	dcesrv_call_auth_info(dce_call, &auth_type, NULL);
	if (dcerpc_binding_get_transport(endpoint->ep_description) != NCACN_IP_TCP ||
	    (auth_type != DCERPC_AUTH_TYPE_KRB5 &&
	     auth_type != DCERPC_AUTH_TYPE_SPNEGO &&
	     auth_type != DCERPC_AUTH_TYPE_NTLMSSP) ||
	    lpcfg_server_role(lp_ctx) != ROLE_ACTIVE_DIRECTORY_DC ||
	    session_info->security_token->num_sids <= PRIMARY_USER_SID_INDEX) {
		return WERR_ACCESS_DENIED;
	}

	topology->samdb = dcesrv_samdb_connect_as_system(mem_ctx, dce_call);
	if (topology->samdb == NULL) {
		return WERR_DS_UNAVAILABLE;
	}
	ret = samdb_server_reference_dn(topology->samdb,
				       mem_ctx,
				       &topology->local_account_dn);
	if (ret != LDB_SUCCESS) {
		return WERR_DS_UNAVAILABLE;
	}
	settings_dn = ldb_dn_new_fmt(mem_ctx,
				     topology->samdb,
				     "CN=DFSR-GlobalSettings,CN=System,%s",
				     ldb_dn_get_linearized(ldb_get_default_basedn(topology->samdb)));
	if (settings_dn == NULL) {
		return WERR_NOT_ENOUGH_MEMORY;
	}
	group = frstrans_find_by_guid(mem_ctx,
				      topology->samdb,
				      settings_dn,
				      LDB_SCOPE_ONELEVEL,
				      "msDFSR-ReplicationGroup",
				      group_attrs,
				      group_id);
	if (group == NULL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	group_type = ldb_msg_find_attr_as_uint(group,
					      "msDFSR-ReplicationGroupType",
					      FRSTRANS_GROUP_OTHER);
	if (group_type != FRSTRANS_GROUP_OTHER && group_type != FRSTRANS_GROUP_SYSVOL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology->group_dn = group->dn;

	ret = ldb_search(topology->samdb,
			 mem_ctx,
			 &result,
			 group->dn,
			 LDB_SCOPE_ONELEVEL,
			 dn_attrs,
			 "(objectClass=msDFSR-Topology)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology_dn = result->msgs[0]->dn;
	if (group_type == FRSTRANS_GROUP_SYSVOL) {
		return frstrans_check_sysvol_connection(mem_ctx,
							 session_info,
							 topology,
							 topology_dn,
							 connection_id);
	}

	connection = frstrans_find_by_guid(mem_ctx,
					   topology->samdb,
					   topology_dn,
					   LDB_SCOPE_SUBTREE,
					   "msDFSR-Connection",
					   connection_attrs,
					   connection_id);
	if (connection == NULL ||
	    !ldb_msg_find_attr_as_bool(connection, "msDFSR-Enabled", false)) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	/* The connection is a child of its receiver. fromServer is its source. */
	inbound_dn = ldb_dn_get_parent(mem_ctx, connection->dn);
	outbound_dn = ldb_msg_find_attr_as_dn(topology->samdb,
					     mem_ctx,
					     connection,
					     "fromServer");
	if (outbound_dn == NULL || inbound_dn == NULL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	outbound_parent_dn = ldb_dn_get_parent(mem_ctx, outbound_dn);
	inbound_parent_dn = ldb_dn_get_parent(mem_ctx, inbound_dn);
	if (outbound_parent_dn == NULL || inbound_parent_dn == NULL ||
	    ldb_dn_compare(outbound_parent_dn, topology_dn) != 0 ||
	    ldb_dn_compare(inbound_parent_dn, topology_dn) != 0 ||
	    ldb_dn_compare(outbound_dn, inbound_dn) == 0) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}

	ret = ldb_search(topology->samdb,
			 mem_ctx,
			 &result,
			 outbound_dn,
			 LDB_SCOPE_BASE,
			 member_attrs,
			 "(objectClass=msDFSR-Member)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	partner_dn = ldb_msg_find_attr_as_dn(topology->samdb,
					     mem_ctx,
					     result->msgs[0],
					     "msDFSR-ComputerReference");
	if (partner_dn == NULL ||
	    ldb_dn_compare(partner_dn, topology->local_account_dn) != 0) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology->local_member_dn = outbound_dn;

	ret = ldb_search(topology->samdb,
			 mem_ctx,
			 &result,
			 inbound_dn,
			 LDB_SCOPE_BASE,
			 member_attrs,
			 "(objectClass=msDFSR-Member)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	partner_dn = ldb_msg_find_attr_as_dn(topology->samdb,
					     mem_ctx,
					     result->msgs[0],
					     "msDFSR-ComputerReference");
	if (partner_dn == NULL ||
	    ldb_dn_compare(partner_dn, topology->local_account_dn) == 0 ||
	    !frstrans_partner_matches(mem_ctx, topology->samdb, session_info, partner_dn, false)) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	topology->return_parent = outbound_dn;
	topology->return_source = inbound_dn;
	return WERR_OK;
}

static WERROR dcesrv_frstrans_CheckConnectivity(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_CheckConnectivity *r)
{
	struct frstrans_topology topology = {0};

	return frstrans_check_connection(dce_call,
					  mem_ctx,
					  &r->in.replica_set_guid,
					  &r->in.connection_guid,
					  &topology);
}

static struct frstrans_connection *frstrans_find_connection(
	struct frstrans_state *state,
	const struct GUID *id)
{
	struct frstrans_connection *connection = NULL;

	if (state == NULL) {
		return NULL;
	}
	for (connection = state->connections;
	     connection != NULL;
	     connection = connection->next) {
		if (GUID_equal(&connection->connection_id, id)) {
			return connection;
		}
	}
	return NULL;
}

static WERROR dcesrv_frstrans_EstablishConnection(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_EstablishConnection *r)
{
	struct frstrans_topology topology = {0};
	struct frstrans_state *state = NULL;
	struct frstrans_connection *connection = NULL;
	WERROR werr;

	*r->out.upstream_protocol_version = FRSTRANS_PROTOCOL_VERSION_W2K3R2;
	*r->out.upstream_flags = 0;
	werr = frstrans_check_connection(dce_call,
					 mem_ctx,
					 &r->in.replica_set_guid,
					 &r->in.connection_guid,
					 &topology);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	if ((r->in.downstream_protocol_version >> 16) != 5 ||
	    r->in.downstream_protocol_version == 0x00050001) {
		return W_ERROR(FRS_ERROR_INCOMPATIBLE_VERSION);
	}

	state = dcesrv_iface_state_find_assoc(dce_call,
					      FRSTRANS_STATE_MAGIC,
					      struct frstrans_state);
	if (state == NULL) {
		NTSTATUS status;

		state = talloc_zero(mem_ctx, struct frstrans_state);
		W_ERROR_HAVE_NO_MEMORY(state);
		status = dcesrv_iface_state_store_assoc(dce_call,
						       FRSTRANS_STATE_MAGIC,
						       state);
		if (!NT_STATUS_IS_OK(status)) {
			return ntstatus_to_werror(status);
		}
	}

	connection = frstrans_find_connection(state, &r->in.connection_guid);
	if (connection == NULL) {
		connection = talloc_zero(state, struct frstrans_connection);
		W_ERROR_HAVE_NO_MEMORY(connection);
		DLIST_ADD(state->connections, connection);
	} else {
		talloc_free_children(connection);
		connection->sessions = NULL;
		connection->poll_id = 0;
	}
	connection->group_id = r->in.replica_set_guid;
	connection->connection_id = r->in.connection_guid;
	return WERR_OK;
}

static WERROR frstrans_authorize_connection(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	const struct GUID *id,
	struct frstrans_connection **result,
	struct frstrans_topology *topology)
{
	struct frstrans_state *state = dcesrv_iface_state_find_assoc(
		dce_call, FRSTRANS_STATE_MAGIC, struct frstrans_state);
	struct frstrans_connection *conn = frstrans_find_connection(state, id);
	WERROR werr;

	if (conn == NULL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	werr = frstrans_check_connection(dce_call, mem_ctx, &conn->group_id,
					  &conn->connection_id, topology);
	if (!W_ERROR_IS_OK(werr)) {
		DLIST_REMOVE(state->connections, conn);
		TALLOC_FREE(conn);
		return werr;
	}

	*result = conn;
	return WERR_OK;
}

static struct frstrans_session *frstrans_find_session(
	const struct frstrans_connection *connection,
	const struct GUID *content_set)
{
	struct frstrans_session *session;

	for (session = connection->sessions; session != NULL; session = session->next) {
		if (GUID_equal(&session->content_set, content_set)) {
			return session;
		}
	}
	return NULL;
}

static const char **frstrans_parse_filters(TALLOC_CTX *mem_ctx, const char *value)
{
	char *lower = strlower_talloc(mem_ctx, value);
	char **list = NULL;

	if (lower == NULL) {
		return NULL;
	}
	list = str_list_make(mem_ctx, lower, ",");
	return discard_const_p(const char *, list);
}

static bool frstrans_source_allowed(TALLOC_CTX *mem_ctx,
				      struct loadparm_context *lp_ctx,
				      const char *root)
{
	int i;

	for (i = 0; i < lpcfg_numservices(lp_ctx); ++i) {
		struct loadparm_service *service = lpcfg_servicebynum(lp_ctx, i);
		const char *path = NULL;

		if (service == NULL ||
		    !lpcfg_parm_bool(lp_ctx, service, "dfsr", "source", false)) {
			continue;
		}
		path = lpcfg_path(service, lpcfg_default_service(lp_ctx), mem_ctx);
		if (path != NULL && strcmp(path, root) == 0) {
			return true;
		}
	}
	return false;
}

static WERROR frstrans_check_subscription(
	TALLOC_CTX *mem_ctx,
	const struct frstrans_topology *topology,
	const struct GUID *group_id,
	const struct GUID *content_set_id,
	struct frstrans_source *source)
{
	static const char *content_attrs[] = {
		"msDFSR-FileFilter", "msDFSR-DirectoryFilter", NULL
	};
	static const char *dn_attrs[] = {"1.1", NULL};
	static const char *subscription_attrs[] = {
		"msDFSR-Enabled", "msDFSR-ReadOnly", "msDFSR-RootPath", NULL
	};
	struct ldb_context *samdb = topology->samdb;
	struct ldb_result *result = NULL;
	struct ldb_dn *settings_dn = NULL;
	struct ldb_dn *content_dn = NULL;
	struct ldb_message *content = NULL;
	struct ldb_dn *subscriber_dn = NULL;
	DATA_BLOB group_blob;
	DATA_BLOB content_blob;
	char *group_filter = NULL;
	char *content_filter = NULL;
	char *member_filter = NULL;
	const char *root_path = NULL;
	NTSTATUS status;
	int ret;

	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 topology->group_dn,
			 LDB_SCOPE_ONELEVEL,
			 dn_attrs,
			 "(objectClass=msDFSR-Content)");
	if (ret != LDB_SUCCESS || result->count != 1) {
		return WERR_NOT_FOUND;
	}
	content_dn = result->msgs[0]->dn;
	content = frstrans_find_by_guid(mem_ctx, samdb, content_dn, LDB_SCOPE_ONELEVEL,
					"msDFSR-ContentSet", content_attrs, content_set_id);
	if (content == NULL) {
		return WERR_NOT_FOUND;
	}

	settings_dn = ldb_dn_new_fmt(mem_ctx,
				     samdb,
				     "CN=DFSR-LocalSettings,%s",
				     ldb_dn_get_linearized(topology->local_account_dn));
	W_ERROR_HAVE_NO_MEMORY(settings_dn);
	status = GUID_to_ndr_blob(group_id, mem_ctx, &group_blob);
	if (!NT_STATUS_IS_OK(status)) {
		return ntstatus_to_werror(status);
	}
	status = GUID_to_ndr_blob(content_set_id, mem_ctx, &content_blob);
	if (!NT_STATUS_IS_OK(status)) {
		return ntstatus_to_werror(status);
	}
	group_filter = ldb_binary_encode(mem_ctx, group_blob);
	content_filter = ldb_binary_encode(mem_ctx, content_blob);
	member_filter = ldb_binary_encode_string(
		mem_ctx, ldb_dn_get_linearized(topology->local_member_dn));
	if (group_filter == NULL || content_filter == NULL || member_filter == NULL) {
		return WERR_NOT_ENOUGH_MEMORY;
	}

	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 settings_dn,
			 LDB_SCOPE_ONELEVEL,
			 dn_attrs,
			 "(&(objectClass=msDFSR-Subscriber)"
			 "(msDFSR-ReplicationGroupGuid=%s)"
			 "(msDFSR-MemberReference=%s))",
			 group_filter,
			 member_filter);
	if (ret != LDB_SUCCESS || result->count != 1) {
		return WERR_NOT_FOUND;
	}
	subscriber_dn = result->msgs[0]->dn;
	ret = ldb_search(samdb,
			 mem_ctx,
			 &result,
			 subscriber_dn,
			 LDB_SCOPE_ONELEVEL,
			 subscription_attrs,
			 "(&(objectClass=msDFSR-Subscription)"
			 "(msDFSR-ReplicationGroupGuid=%s)"
			 "(msDFSR-ContentSetGuid=%s))",
			 group_filter,
			 content_filter);
	if (ret != LDB_SUCCESS || result->count != 1 ||
	    !ldb_msg_find_attr_as_bool(result->msgs[0], "msDFSR-Enabled", false)) {
		return WERR_NOT_FOUND;
	}
	if (ldb_msg_find_attr_as_bool(result->msgs[0], "msDFSR-ReadOnly", false)) {
		return W_ERROR(FRS_ERROR_CONTENTSET_READ_ONLY);
	}
	root_path = ldb_msg_find_attr_as_string(result->msgs[0], "msDFSR-RootPath", "");
	if (root_path[0] == '\0') {
		return WERR_NOT_FOUND;
	}
	if (source != NULL) {
		const char *file_filter = ldb_msg_find_attr_as_string(
			content, "msDFSR-FileFilter", "*.tmp,*.bak,~*");
		const char *directory_filter = ldb_msg_find_attr_as_string(
			content, "msDFSR-DirectoryFilter", "");

		source->root = root_path;
		source->acl_xattr = XATTR_NTACL_NAME;
		if (file_filter[0] != '\0') {
			source->file_filters = frstrans_parse_filters(mem_ctx, file_filter);
			W_ERROR_HAVE_NO_MEMORY(source->file_filters);
		}
		if (directory_filter[0] != '\0') {
			source->directory_filters = frstrans_parse_filters(mem_ctx, directory_filter);
			W_ERROR_HAVE_NO_MEMORY(source->directory_filters);
		}
	}
	return WERR_OK;
}

static WERROR dcesrv_frstrans_EstablishSession(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_EstablishSession *r)
{
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	WERROR werr;

	werr = frstrans_authorize_connection(dce_call, mem_ctx, &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	werr = frstrans_check_subscription(mem_ctx, &topology, &connection->group_id,
					     &r->in.content_set_guid, NULL);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	if (frstrans_find_session(connection, &r->in.content_set_guid) != NULL) {
		return WERR_OK;
	}
	session = talloc_zero(connection, struct frstrans_session);
	W_ERROR_HAVE_NO_MEMORY(session);
	session->transfers = talloc_zero(session, struct frstrans_transfers);
	W_ERROR_HAVE_NO_MEMORY(session->transfers);
	session->content_set = r->in.content_set_guid;
	DLIST_ADD(connection->sessions, session);
	return WERR_OK;
}

static WERROR frstrans_get_source(struct dcesrv_call_state *dce_call,
				  TALLOC_CTX *mem_ctx,
				  const struct frstrans_topology *topology,
				  const struct frstrans_connection *connection,
				  const struct frstrans_session *session,
				  struct frstrans_source *source)
{
	struct loadparm_context *lp_ctx = dce_call->conn->dce_ctx->lp_ctx;
	WERROR werr = frstrans_check_subscription(mem_ctx, topology,
						     &connection->group_id,
						     &session->content_set, source);

	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	if (!frstrans_source_allowed(mem_ctx, lp_ctx, source->root)) {
		return WERR_ACCESS_DENIED;
	}
	{
		static const char *attrs[] = {"1.1", NULL};
		struct ldb_result *reverse = NULL;
		struct dom_sid_buf buf;
		const struct auth_session_info *auth = dcesrv_call_session_info(dce_call);
		const char *from = ldb_binary_encode_string(mem_ctx, ldb_dn_get_linearized(topology->return_source));
		int ret;
		W_ERROR_HAVE_NO_MEMORY(from);
		ret = ldb_search(topology->samdb, mem_ctx, &reverse, topology->return_parent,
				 LDB_SCOPE_ONELEVEL, attrs, "(&%s(fromServer=%s))",
				 topology->sysvol ? "(&(objectClass=nTDSConnection)(!(enabledConnection=FALSE)))" :
				 "(&(objectClass=msDFSR-Connection)(msDFSR-Enabled=TRUE))", from);
		if (ret != LDB_SUCCESS) {
			return WERR_DS_DRA_INTERNAL_ERROR;
		}
		if (reverse->count == 0) {
			source->one_way = talloc_zero(mem_ctx, struct frstrans_one_way);
			W_ERROR_HAVE_NO_MEMORY(source->one_way);
			if (session->journal != NULL && session->transfers->open == 0 &&
			    session->probe_epoch == session->transfers->epoch) {
				source->one_way->offered = &session->journal->known_versions;
				source->one_way->missing = session->missing;
			}
		}
		source->peer_vector_key = talloc_asprintf(
			mem_ctx, "peer-vector/%s",
			dom_sid_str_buf(&auth->security_token->sids[PRIMARY_USER_SID_INDEX], &buf));
		W_ERROR_HAVE_NO_MEMORY(source->peer_vector_key);
	}
	return WERR_OK;
}

static WERROR dcesrv_frstrans_RequestVersionVector(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_RequestVersionVector *r)
{
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	struct frstrans_source source = {0};
	WERROR werr;

	if (r->in.request_type != FRSTRANS_VERSION_REQUEST_NORMAL_SYNC) {
		if (r->in.request_type != FRSTRANS_VERSION_REQUEST_SLOW_SYNC ||
		    r->in.vv_generation != 0 ||
		    r->in.change_type != FRSTRANS_VERSION_CHANGE_ALL) {
			return WERR_NOT_SUPPORTED;
		}
	}
	if (r->in.change_type != FRSTRANS_VERSION_CHANGE_ALL &&
	    r->in.change_type != FRSTRANS_VERSION_CHANGE_NOTIFY) {
		return WERR_INVALID_PARAMETER;
	}
	werr = frstrans_authorize_connection(dce_call, mem_ctx, &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	session = frstrans_find_session(connection, &r->in.content_set_guid);
	if (session == NULL) {
		return W_ERROR(FRS_ERROR_CONTENTSET_NOT_FOUND);
	}
	werr = frstrans_get_source(dce_call, mem_ctx, &topology, connection, session, &source);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}

	if (session->vector_pending) {
		return WERR_BUSY;
	}
	session->sequence = r->in.sequence_number;
	session->request_type = r->in.request_type;
	session->change_type = r->in.change_type;
	session->last_generation = r->in.vv_generation;
	session->vector_pending = true;
	return WERR_OK;
}

static int frstrans_compare_updates(const void *p1, const void *p2)
{
	const struct frstrans_Update *a = p1;
	const struct frstrans_Update *b = p2;

	if (a->present != b->present) {
		return NUMERIC_CMP(a->present, b->present);
	}
	return NUMERIC_CMP(a->gsvn_version, b->gsvn_version);
}

static int frstrans_compare_ranges(const void *p1, const void *p2)
{
	const struct frstrans_VersionVector *a = p1, *b = p2;
	int cmp = GUID_compare(&a->db_guid, &b->db_guid);
	return cmp != 0 ? cmp : NUMERIC_CMP(a->high, b->high);
}

struct frstrans_version_entry {
	struct frstrans_VersionVector version;
	const struct frstrans_JournalRecord *entry;
};

static int frstrans_compare_entries(const void *p1, const void *p2)
{
	const struct frstrans_version_entry *a = p1, *b = p2;
	return frstrans_compare_ranges(&a->version, &b->version);
}

static WERROR dcesrv_frstrans_RequestUpdates(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_RequestUpdates *r)
{
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	struct frstrans_source source = {0};
	const struct frstrans_Journal *journal = NULL;
	struct frstrans_version_entry *ordered = NULL;
	uint32_t count = 0;
	uint64_t cursor = 0;
	uint32_t i;
	uint32_t j;
	WERROR werr;

	*r->out.update_count = 0;
	*r->out.update_status = FRSTRANS_UPDATE_STATUS_DONE;
	ZERO_STRUCTP(r->out.gvsn_db_guid);
	*r->out.gvsn_version = 0;

	werr = frstrans_authorize_connection(dce_call, mem_ctx, &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	session = frstrans_find_session(connection, &r->in.content_set_guid);
	if (session == NULL) {
		return W_ERROR(FRS_ERROR_CONTENTSET_NOT_FOUND);
	}
	werr = frstrans_get_source(dce_call, mem_ctx, &topology, connection, session, &source);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	journal = session->journal;
	if (journal == NULL || strcmp(journal->root, source.root) != 0) {
		return WERR_INVALID_STATE;
	}
	for (j = 0; j < r->in.version_vector_diff_count; ++j) {
		const struct frstrans_VersionVector *range = &r->in.version_vector_diff[j];

		if (range->high <= range->low) {
			return WERR_INVALID_PARAMETER;
		}
	}

	ordered = talloc_array(mem_ctx, struct frstrans_version_entry, journal->count);
	W_ERROR_HAVE_NO_MEMORY(ordered);
	for (i = 0; i < journal->count; i++) {
		const struct frstrans_JournalRecord *entry = &journal->records[i];
		ordered[i].entry = entry;
		ordered[i].version = (struct frstrans_VersionVector) {
			.db_guid = entry->installed ? entry->installed->db_guid : journal->database_id,
			.high = entry->installed ? entry->installed->version : entry->version,
		};
	}
	qsort(ordered, journal->count, sizeof(*ordered), frstrans_compare_entries);
	*r->out.gvsn_db_guid = journal->database_id;
	for (i = 0; i < journal->count; ++i) {
		const struct frstrans_JournalRecord *entry = ordered[i].entry;
		const struct frstrans_VersionVector *version = &ordered[i].version;

		if ((r->in.update_request_type == FRSTRANS_UPDATE_REQUEST_LIVE && !entry->present) ||
		    (r->in.update_request_type == FRSTRANS_UPDATE_REQUEST_TOMBSTONES && entry->present)) {
			continue;
		}

		for (j = 0; j < r->in.version_vector_diff_count; ++j) {
			const struct frstrans_VersionVector *range = &r->in.version_vector_diff[j];

			if (version->high <= range->low || version->high > range->high ||
			    !GUID_equal(&range->db_guid, &version->db_guid)) {
				continue;
			}
			if (count == r->in.credits_available) {
				*r->out.update_status = FRSTRANS_UPDATE_STATUS_MORE;
				if (count == 0) {
					cursor = range->low;
				}
				goto reply;
			}
			frstrans_journal_update(journal, entry, &session->content_set,
						 &r->out.frs_update[count++]);
			if (r->in.hash_requested && entry->present) {
				TALLOC_CTX *hash_frame = talloc_new(mem_ctx);
				uint8_t hash[20];

				if (hash_frame != NULL) {
					NTSTATUS hash_status = frstrans_stage_file(
						hash_frame, journal, entry, source.acl_xattr,
						NULL, hash);

					if (NT_STATUS_IS_OK(hash_status)) {
						memcpy(r->out.frs_update[count - 1].sha1_hash,
						       hash, sizeof(hash));
					}
					TALLOC_FREE(hash_frame);
				}
			}
			cursor = version->high;
			*r->out.gvsn_db_guid = version->db_guid;
			break;
		}
	}

reply:
	if (count > 1) {
		qsort(r->out.frs_update, count, sizeof(r->out.frs_update[0]),
		      frstrans_compare_updates);
	}
	/* Only the initial ALL request is a downstream difference. A cursor
	 * on a later page can omit a move the partner is still processing. */
	if (source.one_way != NULL && session->probe != 0 &&
	    session->transfers->open == 0 && session->probe_epoch == session->transfers->epoch &&
	    r->in.update_request_type == FRSTRANS_UPDATE_REQUEST_ALL &&
	    r->in.credits_available != 0) {
		for (j = 0; j < r->in.version_vector_diff_count; j++) {
			const struct frstrans_VersionVector *v = &r->in.version_vector_diff[j];
			if (GUID_equal(&v->db_guid, &journal->database_id) &&
			    v->low < session->probe && session->probe <= v->high) {
				struct frstrans_Journal *refreshed = NULL;
				NTSTATUS status;
				struct frstrans_JournalVector *missing =
					talloc_zero(session, struct frstrans_JournalVector);
				W_ERROR_HAVE_NO_MEMORY(missing);
				missing->count = r->in.version_vector_diff_count;
				missing->ranges = talloc_memdup(missing, r->in.version_vector_diff,
					missing->count * sizeof(*missing->ranges));
				W_ERROR_HAVE_NO_MEMORY(missing->ranges);
				session->missing = missing;
				/* A polling client can disconnect immediately after this
				 * reply. Commit the observation while its snapshot is
				 * still available, even if it never registers NOTIFY. */
				source.one_way->missing = missing;
				status = frstrans_journal_refresh(
					mem_ctx, dce_call->conn->dce_ctx->lp_ctx, &source,
					&connection->group_id, &session->content_set, &refreshed);
				if (!NT_STATUS_IS_OK(status) && !NT_STATUS_EQUAL(status, NT_STATUS_RETRY)) {
					return ntstatus_to_werror(status);
				}
				break;
			}
		}
	}
	session->probe = 0;
	*r->out.update_count = count;
	*r->out.gvsn_version = cursor;
	return WERR_OK;
}

/* RequestRecords uses network-order fields, low VSN DWORD first. */
static void frstrans_pack_record_id(uint8_t *p, const struct GUID *db, uint64_t vsn)
{
	PUSH_BE_U32(p, 0, db->time_low);
	PUSH_BE_U16(p, 4, db->time_mid);
	PUSH_BE_U16(p, 6, db->time_hi_and_version);
	memcpy(p + 8, db->clock_seq, 2);
	memcpy(p + 10, db->node, 6);
	PUSH_BE_U32(p, 16, (uint32_t)vsn);
	PUSH_BE_U32(p, 20, (uint32_t)(vsn >> 32));
}

static WERROR dcesrv_frstrans_RequestRecords(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_RequestRecords *r)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	struct frstrans_source source = {0};
	struct frstrans_Journal *journal = NULL;
	struct frstrans_version_entry *ordered = NULL;
	struct frstrans_VersionVector cursor = {
		.db_guid = r->in.uid_db_guid, .high = r->in.uid_version,
	};
	uint32_t available = 0;
	uint32_t limit = MIN(*r->in.max_records, FRSTRANS_RECORDS_MAX);
	uint32_t count = 0;
	uint32_t i;
	uint8_t *records = NULL;
	WERROR werr;
	NTSTATUS status;

	*r->out.num_records = 0;
	*r->out.num_bytes = 0;
	*r->out.compressed_records = NULL;
	*r->out.records_status = FRSTRANS_RECORDS_STATUS_DONE;
	*r->out.max_records = limit;
	werr = frstrans_authorize_connection(dce_call, frame,
					      &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		goto done;
	}
	session = frstrans_find_session(connection, &r->in.content_set_guid);
	if (session == NULL) {
		werr = W_ERROR(FRS_ERROR_CONTENTSET_NOT_FOUND);
		goto done;
	}
	if (session->request_type != FRSTRANS_VERSION_REQUEST_SLOW_SYNC) {
		werr = WERR_INVALID_STATE;
		goto done;
	}
	if (limit == 0) {
		werr = WERR_OK;
		goto done;
	}
	werr = frstrans_get_source(dce_call, frame, &topology, connection,
				   session, &source);
	if (!W_ERROR_IS_OK(werr)) {
		goto done;
	}
	status = frstrans_journal_refresh(frame, dce_call->conn->dce_ctx->lp_ctx,
					  &source, &connection->group_id,
					  &session->content_set, &journal);
	if (!NT_STATUS_IS_OK(status)) {
		werr = ntstatus_to_werror(status);
		goto done;
	}
	ordered = talloc_array(frame, struct frstrans_version_entry, journal->count);
	if (ordered == NULL) {
		werr = WERR_NOT_ENOUGH_MEMORY;
		goto done;
	}
	for (i = 0; i < journal->count; ++i) {
		const struct frstrans_JournalRecord *entry = &journal->records[i];
		struct frstrans_ReplicaId id;
		struct frstrans_VersionVector uid;
		if (!entry->present) {
			continue;
		}
		id = frstrans_journal_uid(journal, entry, &session->content_set);
		uid = (struct frstrans_VersionVector){
			.db_guid = id.db_guid, .high = id.version,
		};
		if (frstrans_compare_ranges(&uid, &cursor) > 0) {
			ordered[available++] = (struct frstrans_version_entry){
				.version = uid, .entry = entry,
			};
		}
	}
	qsort(ordered, available, sizeof(*ordered), frstrans_compare_entries);
	count = MIN(available, limit);
	if (available > count) {
		*r->out.records_status = FRSTRANS_RECORDS_STATUS_MORE;
	}
	*r->out.num_bytes = count * 48;
	if (count != 0) {
		records = talloc_array(mem_ctx, uint8_t, *r->out.num_bytes);
		if (records == NULL) {
			werr = WERR_NOT_ENOUGH_MEMORY;
			goto done;
		}
	}
	for (i = 0; i < count; i++) {
		const struct frstrans_JournalRecord *entry = ordered[i].entry;
		const struct frstrans_InstalledVersion *installed = entry->installed;
		const struct frstrans_VersionVector *uid = &ordered[i].version;
		uint8_t *record = records + i * 48;
		frstrans_pack_record_id(record, &uid->db_guid, uid->high);
		frstrans_pack_record_id(record + 24, installed ? &installed->db_guid : &journal->database_id,
					installed ? installed->version : entry->version);
	}
	*r->out.compressed_records = records;
	*r->out.num_records = count;
	if (*r->out.records_status == FRSTRANS_RECORDS_STATUS_DONE) {
		session->request_type = FRSTRANS_VERSION_REQUEST_NORMAL_SYNC;
	}
	werr = WERR_OK;

done:
	TALLOC_FREE(frame);
	return werr;
}

static WERROR frstrans_poll_ready(struct dcesrv_call_state *dce_call,
				   TALLOC_CTX *mem_ctx,
				   struct frstrans_AsyncPoll *r,
				   uint64_t poll_id)
{
	TALLOC_CTX *frame = talloc_stackframe();
	struct frstrans_AsyncResponseContext *response = r->out.response;
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	WERROR werr;

	werr = frstrans_authorize_connection(dce_call, frame, &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		goto done;
	}
	if (connection->poll_id != poll_id) {
		werr = WERR_OPERATION_ABORTED;
		goto done;
	}

	for (session = connection->sessions; session != NULL; session = session->next) {
		struct frstrans_source source = {0};
		struct frstrans_Journal *journal = NULL;
		NTSTATUS status;

		if (!session->vector_pending) {
			continue;
		}
		werr = frstrans_get_source(dce_call, frame, &topology, connection, session,
					    &source);
		if (!W_ERROR_IS_OK(werr)) {
			break;
		}
		if (source.one_way != NULL &&
		    session->request_type == FRSTRANS_VERSION_REQUEST_NORMAL_SYNC) {
			source.one_way->notify = session->change_type == FRSTRANS_VERSION_CHANGE_NOTIFY;
			source.one_way->last_generation = session->last_generation;
			source.one_way->solicit = session->transfers->open == 0 &&
				(!source.one_way->notify ||
				 time_mono(NULL) - session->last_probe_time >= FRSTRANS_POLL_INTERVAL);
		}
		status = frstrans_journal_refresh(frame, dce_call->conn->dce_ctx->lp_ctx,
						   &source, &connection->group_id,
						   &session->content_set, &journal);
		if (NT_STATUS_EQUAL(status, NT_STATUS_RETRY)) {
			continue;
		}
		if (!NT_STATUS_IS_OK(status)) {
			werr = ntstatus_to_werror(status);
			break;
		}
		if (session->change_type == FRSTRANS_VERSION_CHANGE_NOTIFY &&
		    journal->high_version <= session->last_generation) {
			TALLOC_FREE(journal);
			continue;
		}

		if (session->change_type == FRSTRANS_VERSION_CHANGE_ALL) {
			const struct frstrans_JournalVector *known = &journal->known_versions;
			response->response.version_vector = talloc_memdup(mem_ctx, known->ranges,
						(size_t)known->count * sizeof(*known->ranges));
			if (response->response.version_vector == NULL) {
				werr = WERR_NOT_ENOUGH_MEMORY;
				break;
			}
			response->response.version_vector_count = known->count;
			/* Slow-sync records have their own scan. Keep the active
			 * normal difference and paging snapshot intact. */
			if (session->request_type == FRSTRANS_VERSION_REQUEST_NORMAL_SYNC ||
			    session->journal == NULL) {
				TALLOC_FREE(session->missing);
				session->probe = source.one_way != NULL ? source.one_way->probe : 0;
				session->probe_epoch = session->transfers->epoch;
				if (session->probe != 0) {
					session->last_probe_time = time_mono(NULL);
				}
				TALLOC_FREE(session->journal);
				session->journal = talloc_steal(session, journal);
				journal = session->journal;
			}
		}
		response->response.vv_generation = journal->high_version;
		break;
	}

	if (session == NULL) {
		werr = WERR_IO_PENDING;
	} else {
		response->sequence_number = session->sequence;
		response->status = werr;
		session->vector_pending = false;
		werr = WERR_OK;
	}

done:
	TALLOC_FREE(frame);
	return werr;
}

struct frstrans_pending_poll {
	struct dcesrv_call_state *call;
	struct frstrans_AsyncPoll *r;
	uint64_t id;
};

static void frstrans_poll_timer(struct tevent_context *ev,
				struct tevent_timer *timer,
				struct timeval now,
				void *private_data)
{
	struct frstrans_pending_poll *poll =
		talloc_get_type_abort(private_data, struct frstrans_pending_poll);
	WERROR werr = frstrans_poll_ready(poll->call, poll, poll->r, poll->id);

	if (W_ERROR_EQUAL(werr, WERR_IO_PENDING)) {
		struct tevent_timer *next = tevent_add_timer(
			ev, poll, timeval_current_ofs(FRSTRANS_POLL_INTERVAL, 0),
			frstrans_poll_timer, poll);

		if (next != NULL) {
			return;
		}
		werr = WERR_NOT_ENOUGH_MEMORY;
	}
	poll->r->out.result = werr;
	dcesrv_async_reply(poll->call);
}

static WERROR dcesrv_frstrans_AsyncPoll(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_AsyncPoll *r)
{
	struct frstrans_state *state = dcesrv_iface_state_find_assoc(
		dce_call, FRSTRANS_STATE_MAGIC, struct frstrans_state);
	struct frstrans_connection *conn = frstrans_find_connection(state, &r->in.connection_guid);
	struct frstrans_pending_poll *poll = NULL;
	struct tevent_timer *timer = NULL;
	WERROR werr;

	ZERO_STRUCTP(r->out.response);
	if (conn == NULL) {
		return W_ERROR(FRS_ERROR_CONNECTION_INVALID);
	}
	conn->poll_id = ++state->next_poll_id;
	werr = frstrans_poll_ready(dce_call, mem_ctx, r, conn->poll_id);
	if (!W_ERROR_EQUAL(werr, WERR_IO_PENDING)) {
		return werr;
	}
	if (!(dce_call->state_flags & DCESRV_CALL_STATE_FLAG_MAY_ASYNC)) {
		return WERR_BUSY;
	}
	poll = talloc(mem_ctx, struct frstrans_pending_poll);
	W_ERROR_HAVE_NO_MEMORY(poll);
	*poll = (struct frstrans_pending_poll){
		.call = dce_call,
		.r = r,
		.id = conn->poll_id,
	};
	timer = tevent_add_timer(dce_call->event_ctx, poll,
				 timeval_current_ofs(FRSTRANS_POLL_INTERVAL, 0),
				 frstrans_poll_timer, poll);
	W_ERROR_HAVE_NO_MEMORY(timer);
	dce_call->state_flags |= DCESRV_CALL_STATE_FLAG_ASYNC;
	return WERR_OK;
}

/* File transfer and slow sync methods are reserved for later implementation. */
#define FRSTRANS_UNSUPPORTED(call) \
	static WERROR dcesrv_frstrans_ ## call( \
		struct dcesrv_call_state *dce_call, \
		TALLOC_CTX *mem_ctx, struct frstrans_ ## call *r) \
	{ \
		dce_call->fault_code = DCERPC_FAULT_OP_RNG_ERROR; \
		return WERR_NOT_SUPPORTED; \
	}

#define FRSTRANS_UNSUPPORTED_VOID(call) \
	static void dcesrv_ ## call( \
		struct dcesrv_call_state *dce_call, \
		TALLOC_CTX *mem_ctx, struct call *r) \
	{ \
		DCESRV_FAULT_VOID(DCERPC_FAULT_OP_RNG_ERROR); \
	}

FRSTRANS_UNSUPPORTED_VOID(FRSTRANS_UPDATE_CANCEL)
FRSTRANS_UNSUPPORTED_VOID(FRSTRANS_RDC_GET_SIGNATURES)
FRSTRANS_UNSUPPORTED_VOID(FRSTRANS_RDC_PUSH_SOURCE_NEEDS)
FRSTRANS_UNSUPPORTED_VOID(FRSTRANS_RDC_GET_FILE_DATA)
FRSTRANS_UNSUPPORTED_VOID(FRSTRANS_OPNUM_0E_NOT_USED_ON_THE_WIRE)
FRSTRANS_UNSUPPORTED(RawGetFileDataAsync)
FRSTRANS_UNSUPPORTED(RdcGetFileDataAsync)

static WERROR frstrans_transfer_error(NTSTATUS status)
{
	if (NT_STATUS_EQUAL(status, NT_STATUS_RETRY)) {
		return WERR_RETRY;
	}
	return ntstatus_to_werror(status);
}

static WERROR dcesrv_frstrans_InitializeFileTransferAsync(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_InitializeFileTransferAsync *r)
{
	struct frstrans_topology topology = {0};
	struct frstrans_connection *connection = NULL;
	struct frstrans_session *session = NULL;
	struct frstrans_source source = {0};
	struct frstrans_Journal *journal = NULL;
	struct frstrans_JournalRecord *entry = NULL;
	struct frstrans_file_transfer *transfer = NULL;
	struct dcesrv_handle *handle = NULL;
	struct frstrans_RdcFileInfo *info = NULL;
	uint8_t hash[20];
	uint32_t i;
	NTSTATUS status;
	WERROR werr;

	if (r->in.buffer_size > 262144 ||
	    *r->in.staging_policy > FRSTRANS_STAGING_POLICY_RESTATGING_REQUIRED) {
		return WERR_NOT_SUPPORTED;
	}
	werr = frstrans_authorize_connection(dce_call, mem_ctx,
					      &r->in.connection_guid,
					      &connection, &topology);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	session = frstrans_find_session(connection,
					&r->in.frs_update->content_set_guid);
	if (session == NULL) {
		return W_ERROR(FRS_ERROR_CONTENTSET_NOT_FOUND);
	}
	werr = frstrans_get_source(dce_call, mem_ctx, &topology, connection,
				   session, &source);
	if (!W_ERROR_IS_OK(werr)) {
		return werr;
	}
	status = frstrans_journal_refresh(mem_ctx,
					  dce_call->conn->dce_ctx->lp_ctx,
					  &source, &connection->group_id,
					  &session->content_set, &journal);
	if (!NT_STATUS_IS_OK(status)) {
		return ntstatus_to_werror(status);
	}
	for (i = 0; i < journal->count; ++i) {
		struct frstrans_JournalRecord *candidate = &journal->records[i];
		struct frstrans_ReplicaId uid = frstrans_journal_uid(journal, candidate, &session->content_set);
		if (candidate->present &&
		    uid.version == r->in.frs_update->uid_version &&
		    GUID_equal(&uid.db_guid, &r->in.frs_update->uid_db_guid)) {
			entry = candidate;
			break;
		}
	}
	if (entry == NULL) {
		return WERR_NOT_FOUND;
	}
	status = frstrans_stage_file(mem_ctx, journal, entry, source.acl_xattr,
				     &transfer, hash);
	if (!NT_STATUS_IS_OK(status)) {
		return frstrans_transfer_error(status);
	}
	frstrans_journal_update(journal, entry, &session->content_set, r->out.frs_update);
	memcpy(r->out.frs_update->sha1_hash, hash, sizeof(hash));
	info = talloc_zero(mem_ctx, struct frstrans_RdcFileInfo);
	W_ERROR_HAVE_NO_MEMORY(info);
	info->on_disk_file_size = frstrans_transfer_size(transfer);
	info->file_size_estimate = entry->size;
	info->rdc_version = FRSTRANS_RDC_VERSION;
	info->rdc_minimum_compatible_version = FRSTRANS_RDC_VERSION_COMPATIBLE;
	info->compression_algorithm = FRSTRANS_RDC_UNCOMPRESSED;
	info->rdc_signature_levels = 0;
	*r->out.rdc_file_info = info;

	status = frstrans_transfer_read(transfer, r->out.data_buffer,
					r->in.buffer_size, r->out.size_read,
					r->out.is_end_of_file);
	if (!NT_STATUS_IS_OK(status)) {
		return frstrans_transfer_error(status);
	}
	handle = dcesrv_handle_create(dce_call, 0);
	W_ERROR_HAVE_NO_MEMORY(handle);
	if (source.one_way != NULL && !(entry->attributes & FILE_ATTRIBUTE_DIRECTORY)) {
		struct frstrans_transfer_watch *watch = talloc_zero(handle, struct frstrans_transfer_watch);
		W_ERROR_HAVE_NO_MEMORY(watch);
		watch->transfers = talloc_reference(watch, session->transfers);
		W_ERROR_HAVE_NO_MEMORY(watch->transfers);
		watch->transfers->open++;
		watch->transfers->epoch++;
		talloc_set_destructor(watch, frstrans_transfer_closed);
	}
	handle->data = talloc_steal(handle, transfer);
	*r->out.server_context = handle->wire_handle;
	*r->out.staging_policy = *r->in.staging_policy;
	if (r->in.rdc_desired && *r->out.staging_policy == FRSTRANS_STAGING_POLICY_SERVER_DEFAULTY) {
		*r->out.staging_policy = FRSTRANS_STAGING_POLICY_STATGING_REQUIRED;
	}
	return WERR_OK;
}

static WERROR dcesrv_frstrans_RawGetFileData(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_RawGetFileData *r)
{
	struct dcesrv_handle *handle = NULL;
	struct frstrans_file_transfer *transfer = NULL;
	NTSTATUS status;

	if (ndr_policy_handle_empty(r->in.server_context)) {
		return WERR_INVALID_HANDLE;
	}
	DCESRV_PULL_HANDLE_FAULT(handle, r->in.server_context, DCESRV_HANDLE_ANY);
	transfer = talloc_get_type_abort(handle->data, struct frstrans_file_transfer);
	status = frstrans_transfer_read(transfer, r->out.data_buffer,
					r->in.buffer_size, r->out.size_read,
					r->out.is_end_of_file);
	return frstrans_transfer_error(status);
}

static WERROR dcesrv_frstrans_RdcClose(
	struct dcesrv_call_state *dce_call,
	TALLOC_CTX *mem_ctx,
	struct frstrans_RdcClose *r)
{
	struct dcesrv_handle *handle = NULL;

	if (ndr_policy_handle_empty(r->in.server_context)) {
		return WERR_INVALID_HANDLE;
	}
	DCESRV_PULL_HANDLE_FAULT(handle, r->in.server_context, DCESRV_HANDLE_ANY);
	TALLOC_FREE(handle);
	ZERO_STRUCTP(r->out.server_context);
	return WERR_OK;
}

#include "librpc/gen_ndr/ndr_frstrans_s.c"

/*
 * The conformance count must be bounded before the generated pull routine
 * allocates the array. It checks the explicit count but checks equality only
 * after decoding the array.
 */
static enum ndr_err_code frstrans_check_update_conformance(struct ndr_pull probe)
{
	struct GUID guid;
	uint32_t unused;
	uint16_t request_type;
	uint32_t count;
	uint32_t conformant_count;

	NDR_CHECK(ndr_pull_GUID(&probe, NDR_SCALARS, &guid));
	NDR_CHECK(ndr_pull_GUID(&probe, NDR_SCALARS, &guid));
	NDR_CHECK(ndr_pull_uint32(&probe, NDR_SCALARS, &unused));
	NDR_CHECK(ndr_pull_uint32(&probe, NDR_SCALARS, &unused));
	NDR_CHECK(ndr_pull_enum_uint1632(&probe, NDR_SCALARS, &request_type));
	NDR_CHECK(ndr_pull_uint32(&probe, NDR_SCALARS, &count));
	NDR_CHECK(ndr_pull_uint3264(&probe, NDR_SCALARS, &conformant_count));
	if (count != conformant_count || count > 1024) {
		return NDR_ERR_ARRAY_SIZE;
	}
	return NDR_ERR_SUCCESS;
}

static NTSTATUS frstrans_ndr_pull(struct dcesrv_call_state *dce_call,
				  TALLOC_CTX *mem_ctx,
				  struct ndr_pull *pull,
				  void **request)
{
	uint16_t opnum = dce_call->pkt.u.request.opnum;

	if (opnum > NDR_FRSTRANS_REQUESTRECORDS &&
	    opnum != NDR_FRSTRANS_INITIALIZEFILETRANSFERASYNC &&
	    opnum != NDR_FRSTRANS_RAWGETFILEDATA &&
	    opnum != NDR_FRSTRANS_RDCCLOSE) {
		dce_call->fault_code = DCERPC_FAULT_OP_RNG_ERROR;
		return NT_STATUS_NET_WRITE_FAULT;
	}
	if (dce_call->pkt.u.request.opnum == NDR_FRSTRANS_REQUESTUPDATES) {
		enum ndr_err_code err = frstrans_check_update_conformance(*pull);

		if (!NDR_ERR_CODE_IS_SUCCESS(err)) {
			dce_call->fault_code = DCERPC_FAULT_NDR;
			return NT_STATUS_NET_WRITE_FAULT;
		}
	}
	return frstrans__op_ndr_pull(dce_call, mem_ctx, pull, request);
}

static NTSTATUS frstrans_init_server(
	struct dcesrv_context *dce_ctx,
	const struct dcesrv_endpoint_server *ep_server)
{
	struct dcesrv_interface iface = dcesrv_frstrans_interface;

	iface.ndr_pull = frstrans_ndr_pull;
	return dcesrv_interface_register(dce_ctx,
					  "ncacn_ip_tcp:",
					  NULL,
					  &iface,
					  NULL);
}
