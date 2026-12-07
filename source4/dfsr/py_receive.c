/* Python transport adapter for the native staged-stream receiver.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "lib/replace/system/python.h"
#include "includes.h"
#include "dfsr/receive.h"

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
			return PyErr_Occurred() ? NT_STATUS_UNSUCCESSFUL : NT_STATUS_OK;
		}
		if (!PyBytes_Check(s->chunk)) {
			PyErr_SetString(PyExc_TypeError, "DFS-R transport must return bytes");
			return NT_STATUS_INVALID_PARAMETER;
		}
		if (PyBytes_GET_SIZE(s->chunk) != 0) {
			*data = data_blob_const(PyBytes_AS_STRING(s->chunk), PyBytes_GET_SIZE(s->chunk));
			return NT_STATUS_OK;
		}
	}
}

static NTSTATUS py_write_chunk(void *context, const uint8_t *data, size_t size)
{
	struct py_stream *s = context;
	PyObject *result = PyObject_CallMethod(s->output, "write", "y#", data, (Py_ssize_t)size);
	Py_ssize_t written;
	if (result == NULL) {
		return NT_STATUS_UNSUCCESSFUL;
	}
	written = PyLong_AsSsize_t(result);
	Py_DECREF(result);
	if (written < 0 || (size_t)written != size) {
		if (!PyErr_Occurred()) {
			PyErr_SetString(PyExc_OSError, "short write to DFS-R staged file");
		}
		return NT_STATUS_UNSUCCESSFUL;
	}
	return NT_STATUS_OK;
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

	if (!PyArg_ParseTuple(args, "Oy#O:receive", &source, &hash, &hash_size, &s.output)) {
		return NULL;
	}
	if (hash_size != 20) {
		PyErr_SetString(PyExc_ValueError, "DFS-R file hash must contain 20 bytes");
		return NULL;
	}
	s.iterator = PyObject_GetIter(source);
	if (s.iterator == NULL) {
		return NULL;
	}
	frame = talloc_stackframe();
	status = dfsr_receive_stream(frame, &s, py_next_chunk,
				     s.output == Py_None ? NULL : py_write_chunk, hash, &m);
	if (NT_STATUS_IS_OK(status)) {
		result = Py_BuildValue("IKKy#", m.attributes, (unsigned long long)m.access_time,
				       (unsigned long long)m.write_time, m.security_descriptor.data,
				       (Py_ssize_t)m.security_descriptor.length);
	} else if (!PyErr_Occurred()) {
		PyErr_Format(PyExc_ValueError, "invalid DFS-R staged stream: %s", nt_errstr(status));
	}
	Py_XDECREF(s.chunk);
	Py_DECREF(s.iterator);
	TALLOC_FREE(frame);
	return result;
}

static PyMethodDef methods[] = {
	{ "receive", receive, METH_VARARGS, "Validate a DFS-R transfer and stream it to a file." },
	{ NULL }
};

static struct PyModuleDef module = {
	PyModuleDef_HEAD_INIT, .m_name = "_dfsr", .m_size = -1, .m_methods = methods
};

PyMODINIT_FUNC PyInit__dfsr(void);
PyMODINIT_FUNC PyInit__dfsr(void)
{
	return PyModule_Create(&module);
}
