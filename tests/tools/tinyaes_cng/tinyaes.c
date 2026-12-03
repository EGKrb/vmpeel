/* tinyaes's interface - AES(key, iv).CTR_xcrypt_buffer(data) - on Windows' own AES (CNG's bcrypt.dll: ECB blocks of a
   big-endian 128-bit counter, as tiny-AES-c's CTR mode), as a binary extension like the real one.

   PyInstaller < 6 encrypts its modules with the `tinyaes` extension (pip install tinyaes), which this machine does not
   have: this stands in for it, for the tests' PyInstaller 5 builds only (tests/tools/realtools.py builds it). It shares
   no code with vmpfuse's AES (src/py/vmpfuse/layers/aes.py), so a program PyInstaller encrypted with it checks that
   decryptor against an independent implementation. It must be an extension: PyInstaller's loader imports it before it
   can read its (encrypted) archive of Python modules. */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <windows.h>
#include <bcrypt.h>

typedef struct {
    PyObject_HEAD
    BCRYPT_ALG_HANDLE alg;
    BCRYPT_KEY_HANDLE key;
    unsigned char counter[16];
    unsigned char stream[16];
    int used; /* bytes of `stream` already consumed (16: none left) */
} AESObject;

static int aes_init(AESObject *self, PyObject *args, PyObject *kwds)
{
    static char *kwlist[] = {"key", "iv", NULL};
    Py_buffer key = {0}, iv = {0};
    NTSTATUS st;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "y*|y*", kwlist, &key, &iv))
        return -1;
    if (key.len != 16 && key.len != 24 && key.len != 32) {
        PyErr_SetString(PyExc_ValueError, "AES key must be 16, 24 or 32 bytes");
        goto fail;
    }
    if (iv.buf && iv.len != 16) {
        PyErr_SetString(PyExc_ValueError, "the IV must be 16 bytes");
        goto fail;
    }
    memset(self->counter, 0, 16);
    if (iv.buf)
        memcpy(self->counter, iv.buf, 16);
    self->used = 16;
    st = BCryptOpenAlgorithmProvider(&self->alg, BCRYPT_AES_ALGORITHM, NULL, 0);
    if (BCRYPT_SUCCESS(st))
        st = BCryptSetProperty(self->alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB,
                               sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (BCRYPT_SUCCESS(st))
        st = BCryptGenerateSymmetricKey(self->alg, &self->key, NULL, 0, (PUCHAR)key.buf, (ULONG)key.len, 0);
    if (!BCRYPT_SUCCESS(st)) {
        PyErr_Format(PyExc_OSError, "CNG AES failed: NTSTATUS 0x%08lX", (unsigned long)st);
        goto fail;
    }
    PyBuffer_Release(&key);
    if (iv.buf)
        PyBuffer_Release(&iv);
    return 0;
fail:
    PyBuffer_Release(&key);
    if (iv.buf)
        PyBuffer_Release(&iv);
    return -1;
}

static void aes_dealloc(AESObject *self)
{
    if (self->key)
        BCryptDestroyKey(self->key);
    if (self->alg)
        BCryptCloseAlgorithmProvider(self->alg, 0);
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static int next_block(AESObject *self)
{
    ULONG n = 0;
    int i;
    NTSTATUS st = BCryptEncrypt(self->key, self->counter, 16, NULL, NULL, 0, self->stream, 16, &n, 0);
    if (!BCRYPT_SUCCESS(st) || n != 16) {
        PyErr_Format(PyExc_OSError, "BCryptEncrypt failed: NTSTATUS 0x%08lX", (unsigned long)st);
        return -1;
    }
    for (i = 15; i >= 0; i--) /* big-endian increment, as tiny-AES-c */
        if (++self->counter[i])
            break;
    self->used = 0;
    return 0;
}

static PyObject *aes_ctr(AESObject *self, PyObject *args)
{
    Py_buffer data;
    PyObject *out;
    unsigned char *o;
    const unsigned char *in;
    Py_ssize_t i;
    if (!self->key) {
        PyErr_SetString(PyExc_ValueError, "AES object not initialized");
        return NULL;
    }
    if (!PyArg_ParseTuple(args, "y*", &data))
        return NULL;
    out = PyBytes_FromStringAndSize(NULL, data.len);
    if (!out) {
        PyBuffer_Release(&data);
        return NULL;
    }
    o = (unsigned char *)PyBytes_AS_STRING(out);
    in = (const unsigned char *)data.buf;
    for (i = 0; i < data.len; i++) {
        if (self->used == 16 && next_block(self) < 0) {
            Py_DECREF(out);
            PyBuffer_Release(&data);
            return NULL;
        }
        o[i] = in[i] ^ self->stream[self->used++];
    }
    PyBuffer_Release(&data);
    return out;
}

static PyMethodDef aes_methods[] = {
    {"CTR_xcrypt_buffer", (PyCFunction)aes_ctr, METH_VARARGS, "encrypt or decrypt with AES in CTR mode"},
    {NULL}
};

static PyTypeObject AESType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "tinyaes.AES",
    .tp_basicsize = sizeof(AESObject),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_new = PyType_GenericNew,
    .tp_init = (initproc)aes_init,
    .tp_dealloc = (destructor)aes_dealloc,
    .tp_methods = aes_methods,
};

static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "tinyaes", NULL, -1, NULL};

PyMODINIT_FUNC PyInit_tinyaes(void)
{
    PyObject *m;
    if (PyType_Ready(&AESType) < 0)
        return NULL;
    m = PyModule_Create(&module);
    if (!m)
        return NULL;
    Py_INCREF(&AESType);
    if (PyModule_AddObject(m, "AES", (PyObject *)&AESType) < 0) {
        Py_DECREF(&AESType);
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
