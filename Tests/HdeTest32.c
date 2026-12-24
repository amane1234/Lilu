// hde32.c for the host, see HdeTest.c. It is a file of its own, for its constants have the names of those of hde64.c.
#include <stdint.h>
#include <string.h>

#ifndef _M_IX86
#define _M_IX86 1
#endif
#include "../hde/hde32.c"

unsigned int hde32_length(const void *code, int *error) {
    hde32s hs;
    unsigned int len = hde32_disasm(code, &hs);
    *error = (hs.flags & F_ERROR) != 0;
    return len;
}
