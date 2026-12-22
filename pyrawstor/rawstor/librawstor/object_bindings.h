#ifndef PYRAWSTOR_OBJECT_BINDINGS_H
#define PYRAWSTOR_OBJECT_BINDINGS_H

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#ifdef __cplusplus
extern "C" {
#endif

// Borrowed references to module-owned heap types (Py_LIMITED_API-compatible).
// NULL until py_rawstor_types_init() creates them at module init time.
extern PyTypeObject* PyObjectSpecType;
extern PyTypeObject* PyLocationInfoType;
extern PyTypeObject* PyObjectMetaType;
extern PyTypeObject* PyObjectConfigType;

int py_rawstor_types_init(PyObject* module);

PyObject* py_rawstor_object_list(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_list_held(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_create(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_create_at(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_create_version(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_spec(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_meta(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_sync_accept(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_remove(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_resize(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_migrate(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_mirrors(PyObject* self, PyObject* args);

PyObject* py_rawstor_location_drain(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_transfer(PyObject* self, PyObject* args);

PyObject* py_rawstor_location_topology(PyObject* self, PyObject* args);
PyObject* py_rawstor_target_account(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_chunks(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_slots(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_versions(PyObject* self, PyObject* args);

PyObject* py_rawstor_object_export(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_create_at_from_file(PyObject* self, PyObject* args);
PyObject*
py_rawstor_object_create_at_from_target(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_create_from_file(PyObject* self, PyObject* args);
PyObject* py_rawstor_object_create_from_target(PyObject* self, PyObject* args);

PyObject* py_rawstor_location_info(PyObject* self, PyObject* args);

#ifdef __cplusplus
}
#endif

#endif // PYRAWSTOR_OBJECT_BINDINGS_H
