/*
 * depo_stub.c — Windows stand-in for src/depo/depo.c.
 *
 * The full depo.c contains the cutedepo CLI (getopt parsing, .app
 * bundle wrapping, archive ops). None of that ports cleanly to MSVC
 * (POSIX getopt, mach-o bundle layout, ptrace). Downstream Rust
 * consumers (rotocoin-security) only need two depo helpers exposed as
 * extern "C", so on Windows we link this stub instead of the full
 * translation unit.
 *
 * If you add a new depo_ symbol referenced by Rust, mirror it here.
 */

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)

#include <windows.h>

/* Guaranteed memory zeroing — Windows ships SecureZeroMemory in
 * winbase.h, which the compiler can't optimise away. */
void depo_secure_zero(void *p, size_t l) {
    if (p && l > 0) SecureZeroMemory(p, l);
}

/* Process-hardening hooks — anti-debug + dump suppression. Windows
 * has no portable PT_DENY_ATTACH equivalent; CreateProcess with
 * DEBUG_PROCESS or attaching the debugger is a privileged operation.
 * Suppress crash dumps for this process via the unhandled-exception
 * filter as a minimal hardening posture. */
void depo_harden_process(void) {
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
}

/* Optional secure allocators that Rust code may bind via dlsym-style
 * exports. Allocate with VirtualAlloc + VirtualLock so the pages
 * resist swap; free clears the region first. */
void *depo_secure_alloc(size_t l) {
    if (l == 0) return NULL;
    void *p = VirtualAlloc(NULL, l, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    VirtualLock(p, l);
    return p;
}

void depo_secure_free(void *p, size_t l) {
    if (!p) return;
    if (l > 0) SecureZeroMemory(p, l);
    VirtualUnlock(p, l);
    VirtualFree(p, 0, MEM_RELEASE);
}

#endif /* _WIN32 */
