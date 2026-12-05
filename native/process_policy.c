#define _WIN32_WINNT 0x0A00
#include <windows.h>

static DWORD enforce(PROCESS_MITIGATION_POLICY policy, DWORD required, DWORD forbidden)
{
    DWORD actual;
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &actual, sizeof actual))
        return GetLastError();
    DWORD wanted = (actual | required) & ~forbidden;
    if (actual != wanted && !SetProcessMitigationPolicy(policy, &wanted, sizeof wanted))
        return GetLastError();
    if (!GetProcessMitigationPolicy(GetCurrentProcess(), policy, &actual, sizeof actual))
        return GetLastError();
    return (actual & (required | forbidden)) == required ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

DWORD rspa_harden_process(void)
{
    DWORD err;
    SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return GetLastError();
    /* Prohibit dynamic code, including thread opt-out and remote downgrade. */
    err = enforce(ProcessDynamicCodePolicy, 1, 2 | 4);
    if (err) return err;
    err = enforce(ProcessExtensionPointDisablePolicy, 1, 0);
    if (err) return err;
    /* NoRemoteImages, NoLowMandatoryLabelImages, PreferSystem32Images. */
    err = enforce(ProcessImageLoadPolicy, 1 | 2 | 4, 0);
    if (err) return err;
    return enforce(ProcessStrictHandleCheckPolicy, 1 | 2, 0);
}
