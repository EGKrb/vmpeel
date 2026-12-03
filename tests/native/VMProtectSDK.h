/* vmp-fusion: VMProtect's SDK markers as no-ops, to build tests/data/vmp311/vmp_target.c unprotected
   (tests/native: the native snapshot's test program, same functions, no VM). */
#pragma once
#define VMProtectBeginVirtualization(name)
#define VMProtectBegin(name)
#define VMProtectEnd()
