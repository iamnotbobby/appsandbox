#ifndef INSPECT_H
#define INSPECT_H

#include "netgate.h"

enum { INSPECT_OFF, INSPECT_STARTING, INSPECT_ON, INSPECT_STOPPING };

typedef struct {
    int     state;
    wchar_t url[128];
    wchar_t problem[256];
    wchar_t setup[MAX_PATH]; /* set while the VM still needs these files */
} InspectStatus;

void inspect_init(void);
void inspect_shutdown(void);
void inspect_vm_stopped(UINT64 vm);
void inspect_vm_deleted(UINT64 vm);

ASB_API void inspect_start(UINT64 vm, BOOL save);
ASB_API void inspect_stop(UINT64 vm);
ASB_API void inspect_get_status(UINT64 vm, InspectStatus *status);
ASB_API BOOL inspect_any_running(void);
/* Returns how many are left. */
ASB_API int  inspect_captures(BOOL delete_them);

#endif
