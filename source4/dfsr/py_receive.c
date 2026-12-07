/* Python transport adapter for the native staged-stream receiver.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "lib/replace/system/python.h"
#include "includes.h"
#include <pytalloc.h>
#include "librpc/rpc/pyrpc_util.h"
#include "dfsr/transport.h"

#ifdef AD_DC_BUILD_IS_ENABLED
#include "auth/credentials/pycredentials.h"
#include "param/pyparam.h"
#include "dfsr/worker.h"

static bool report_progress(void *private_data, const char *line)
{
	PyGILState_STATE state = PyGILState_Ensure();
	PyObject *output = private_data;
	bool ok = PyErr_CheckSignals() == 0 &&
		  PyFile_WriteString(line, output) == 0 &&
		  PyFile_WriteString("\n", output) == 0;
	if (ok) {
		PyObject *result = PyObject_CallMethod(output, "flush", NULL);
		ok = result != NULL;
		Py_XDECREF(result);
	}
	PyGILState_Release(state);
	return ok;
}

static PyObject *run(PyObject *self, PyObject *args)
{
	PyObject *py_lp, *py_creds, *output;
	const char *state_path;
	int interval, retry_min, retry_max;
	struct loadparm_context *lp;
	struct cli_credentials *creds;
	TALLOC_CTX *ctx;
	NTSTATUS status;

	if (!PyArg_ParseTuple(args,
			      "OOziiiO:run",
			      &py_lp,
			      &py_creds,
			      &state_path,
			      &interval,
			      &retry_min,
			      &retry_max,
			      &output))
	{
		return NULL;
	}
	if (interval < 0 || retry_min < 1 || retry_max < retry_min) {
		PyErr_SetString(PyExc_ValueError,
				"invalid replication interval or retry delay");
		return NULL;
	}
	ctx = talloc_new(NULL);
	if (ctx == NULL) {
		return PyErr_NoMemory();
	}
	lp = lpcfg_from_py_object(ctx, py_lp);
	creds = PyCredentials_AsCliCredentials(py_creds);
	if (lp == NULL || creds == NULL) {
		talloc_free(ctx);
		return NULL;
	}
	Py_BEGIN_ALLOW_THREADS status = dfsr_run(ctx,
						 lp,
						 creds,
						 state_path,
						 interval,
						 retry_min,
						 retry_max,
						 report_progress,
						 output);
	Py_END_ALLOW_THREADS talloc_free(ctx);
	if (PyErr_Occurred() || PyErr_CheckSignals() < 0) {
		return NULL;
	}
	if (!NT_STATUS_IS_OK(status)) {
		PyErr_SetNTSTATUS(status);
		return NULL;
	}
	Py_RETURN_NONE;
}
#endif

struct py_stream {
	PyObject *iterator;
	PyObject *chunk;
	PyObject *output;
};

static NTSTATUS py_next_chunk(void *context, DATA_BLOB *data)
{
	struct py_stream *s = context;
	for (;;) {
		Py_CLEAR(s->chunk);
		s->chunk = PyIter_Next(s->iterator);
		if (s->chunk == NULL) {
			*data = data_blob_null;
			return PyErr_Occurred() ? NT_STATUS_UNSUCCESSFUL
						: NT_STATUS_OK;
		}
		if (!PyBytes_Check(s->chunk)) {
			PyErr_SetString(PyExc_TypeError,
					"DFS-R transport must return bytes");
			return NT_STATUS_INVALID_PARAMETER;
		}
		if (PyBytes_GET_SIZE(s->chunk) != 0) {
			*data = data_blob_const(PyBytes_AS_STRING(s->chunk),
						PyBytes_GET_SIZE(s->chunk));
			return NT_STATUS_OK;
		}
	}
}

static NTSTATUS py_write_chunk(void *context, const uint8_t *data, size_t size)
{
	struct py_stream *s = context;
	PyObject *result = PyObject_CallMethod(
		s->output, "write", "y#", data, (Py_ssize_t)size);
	Py_ssize_t written;
	if (result == NULL) {
		return NT_STATUS_UNSUCCESSFUL;
	}
	written = PyLong_AsSsize_t(result);
	Py_DECREF(result);
	if (written < 0 || (size_t)written != size) {
		if (!PyErr_Occurred()) {
			PyErr_SetString(PyExc_OSError,
					"short write to DFS-R staged file");
		}
		return NT_STATUS_UNSUCCESSFUL;
	}
	return NT_STATUS_OK;
}

static PyObject *metadata_tuple(const struct dfsr_metadata *m)
{
	return Py_BuildValue("IKKy#",
			     m->attributes,
			     (unsigned long long)m->access_time,
			     (unsigned long long)m->write_time,
			     m->security_descriptor.data,
			     (Py_ssize_t)m->security_descriptor.length);
}

static PyObject *download(PyObject *self, PyObject *args)
{
	PyObject *py_binding, *py_connection, *py_update;
	int fd, require_version;
	struct GUID *connection = NULL;
	struct frstrans_Update *update = NULL;
	dcerpc_InterfaceObject *rpc = NULL;
	struct dfsr_metadata m;
	TALLOC_CTX *frame = NULL;
	PyObject *result = NULL;
	NTSTATUS status;

	if (!PyArg_ParseTuple(args,
			      "OOOip:download",
			      &py_binding,
			      &py_connection,
			      &py_update,
			      &fd,
			      &require_version))
	{
		return NULL;
	}
	if (!py_check_dcerpc_type(py_binding,
				  "samba.dcerpc.frstrans",
				  "frstrans"))
	{
		return NULL;
	}
	rpc = (dcerpc_InterfaceObject *)py_binding;
	connection = pytalloc_get_type(py_connection, struct GUID);
	update = pytalloc_get_type(py_update, struct frstrans_Update);
	if (connection == NULL || update == NULL) {
		return NULL;
	}
	frame = talloc_stackframe();
	status = dfsr_download(frame,
			       rpc->binding_handle,
			       connection,
			       update,
			       require_version,
			       fd,
			       &m);
	if (NT_STATUS_IS_OK(status)) {
		result = metadata_tuple(&m);
	} else {
		PyErr_SetDCERPCStatus(rpc->pipe, status);
	}
	TALLOC_FREE(frame);
	return result;
}

static PyObject *receive(PyObject *self, PyObject *args)
{
	struct py_stream s = {0};
	PyObject *source = NULL, *result = NULL;
	const uint8_t *hash = NULL;
	Py_ssize_t hash_size;
	struct dfsr_metadata m;
	NTSTATUS status;
	TALLOC_CTX *frame = NULL;

	if (!PyArg_ParseTuple(args,
			      "Oy#O:receive",
			      &source,
			      &hash,
			      &hash_size,
			      &s.output))
	{
		return NULL;
	}
	if (hash_size != 20) {
		PyErr_SetString(PyExc_ValueError,
				"DFS-R file hash must contain 20 bytes");
		return NULL;
	}
	s.iterator = PyObject_GetIter(source);
	if (s.iterator == NULL) {
		return NULL;
	}
	frame = talloc_stackframe();
	status = dfsr_receive_stream(frame,
				     &s,
				     py_next_chunk,
				     s.output == Py_None ? NULL
							 : py_write_chunk,
				     hash,
				     &m);
	if (NT_STATUS_IS_OK(status)) {
		result = metadata_tuple(&m);
	} else if (!PyErr_Occurred()) {
		PyErr_Format(PyExc_ValueError,
			     "invalid DFS-R staged stream: %s",
			     nt_errstr(status));
	}
	Py_XDECREF(s.chunk);
	Py_DECREF(s.iterator);
	TALLOC_FREE(frame);
	return result;
}

static PyMethodDef methods[] = {
#ifdef AD_DC_BUILD_IS_ENABLED
	{"run", run, METH_VARARGS, "Run the native DFS-R receiver."},
#endif
	{"download",
	 download,
	 METH_VARARGS,
	 "Download and verify a file over MS-FRS2."},
	{"receive",
	 receive,
	 METH_VARARGS,
	 "Validate a DFS-R transfer and stream it to a file."},
	{NULL}};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT,
				    .m_name = "_dfsr",
				    .m_size = -1,
				    .m_methods = methods};

PyMODINIT_FUNC PyInit__dfsr(void);
PyMODINIT_FUNC PyInit__dfsr(void)
{
	return PyModule_Create(&module);
}
