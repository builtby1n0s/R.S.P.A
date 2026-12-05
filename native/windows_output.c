#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000003
#include <windows.h>
#include <stddef.h>
#include <aclapi.h>
#include <winternl.h>
#ifndef FILE_REMOTE_DEVICE
#define FILE_REMOTE_DEVICE 0x00000010 /* FILE_FS_DEVICE_INFORMATION.Characteristics, ntddk.h */
#endif

/* Pin the actual local NTFS root before accepting a relative file name. The
 * volume GUID and drive must name the same device, excluding SUBST directories.
 * Opening beneath this handle avoids a second DOS drive lookup or any reparse. */
static DWORD local_root(WCHAR drive, HANDLE *root)
{
    WCHAR mount[] = {drive, L':', L'\\', 0}, guid[64], device[1024], volume[1024], fs[32];
    WCHAR letter[] = {drive, L':', 0};
    if (drive < L'A' || drive > L'Z' || GetDriveTypeW(mount) != DRIVE_FIXED)
        return ERROR_BAD_UNIT;
    if (!GetVolumeNameForVolumeMountPointW(mount, guid, ARRAYSIZE(guid))) return GetLastError();
    size_t n = wcslen(guid);
    if (n != 49 || wcsncmp(guid, L"\\\\?\\Volume{", 11) || guid[n-1] != L'\\') return ERROR_BAD_UNIT;
    guid[n-1] = 0;
    if (!QueryDosDeviceW(letter, device, ARRAYSIZE(device)) ||
        !QueryDosDeviceW(guid+4, volume, ARRAYSIZE(volume))) return GetLastError();
    if (_wcsicmp(device, volume) || wcsncmp(volume, L"\\Device\\", 8) || !volume[8])
        return ERROR_BAD_UNIT;
    n = wcslen(volume);
    if (n + 2 > ARRAYSIZE(volume)) return ERROR_INVALID_NAME;
    volume[n++] = L'\\';
    volume[n] = 0;
    UNICODE_STRING name = {(USHORT)(n * sizeof(WCHAR)), (USHORT)(n * sizeof(WCHAR)), volume};
    OBJECT_ATTRIBUTES attr;
    IO_STATUS_BLOCK io;
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE, NULL, NULL);
    NTSTATUS st = NtOpenFile(root, FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &attr, &io, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(st)) { *root = NULL; return RtlNtStatusToDosError(st); }
    /* Dynamic-volume device names may contain multiple components. Validate
     * the opened root using its filesystem-relative name, independently of the
     * storage driver's device naming convention. */
    FILE_NAME_INFO root_name;
    if (!GetFileInformationByHandleEx(*root, FileNameInfo, &root_name, sizeof root_name))
        return GetLastError();
    if (root_name.FileNameLength != sizeof(WCHAR) || root_name.FileName[0] != L'\\')
        return ERROR_BAD_UNIT;
    FILE_FS_DEVICE_INFORMATION info;
    st = NtQueryVolumeInformationFile(*root, &io, &info, sizeof info, FileFsDeviceInformation);
    if (!NT_SUCCESS(st)) return RtlNtStatusToDosError(st);
    if ((info.Characteristics & FILE_REMOTE_DEVICE) ||
        (info.DeviceType != FILE_DEVICE_DISK && info.DeviceType != FILE_DEVICE_DISK_FILE_SYSTEM))
        return ERROR_BAD_UNIT;
    DWORD flags;
    if (!GetVolumeInformationByHandleW(*root, NULL, 0, NULL, NULL, &flags, fs, ARRAYSIZE(fs)))
        return GetLastError();
    return !wcscmp(fs, L"NTFS") && (flags & FILE_PERSISTENT_ACLS) ? ERROR_SUCCESS : ERROR_NOT_SUPPORTED;
}

typedef struct {
    SECURITY_DESCRIPTOR sd;
    union { TOKEN_USER align; BYTE data[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } user;
    union { ACL align; BYTE data[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE]; } acl;
} private_security;

static DWORD current_user_security(private_security *security)
{
    DWORD size, err = ERROR_SUCCESS;
    HANDLE token = NULL;
    PSID sid;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        err = GetLastError();
        if (err != ERROR_NO_TOKEN) goto finish;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            err = GetLastError();
            goto finish;
        }
    }
    if (!GetTokenInformation(token, TokenUser, &security->user, sizeof security->user, &size)) {
        err = GetLastError();
        goto finish;
    }
    sid = security->user.align.User.Sid;
    if (!InitializeAcl(&security->acl.align, sizeof security->acl, ACL_REVISION) ||
        !AddAccessAllowedAce(&security->acl.align, ACL_REVISION, FILE_ALL_ACCESS, sid) ||
        !InitializeSecurityDescriptor(&security->sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(&security->sd, sid, FALSE) ||
        !SetSecurityDescriptorDacl(&security->sd, TRUE, &security->acl.align, FALSE) ||
        !SetSecurityDescriptorControl(&security->sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        err = GetLastError();
        goto finish;
    }
    err = ERROR_SUCCESS;
finish:
    if (token) CloseHandle(token);
    return err;
}

/* New single-file outputs start with deletion armed in the create operation. No secret is
 * written until the filesystem has returned the expected protected DACL. */
/* 0 read file, 1 ciphertext, 2 private output, 3 counter, 4 read/write
 * delete-on-close spool, 5 read directory, 8 read a single-link member,
 * 9 pin an ancestor directory. Archive creation uses the transaction below. */
DWORD rspa_open_relative(HANDLE root, WCHAR *path, USHORT bytes, int mode, HANDLE *out)
{
    HANDLE file = INVALID_HANDLE_VALUE;
    PSECURITY_DESCRIPTOR actual = NULL;
    private_security security;
    BOOL input = mode == 0 || mode == 5 || mode == 8 || mode == 9, counter = mode == 3;
    BOOL directory = mode == 5 || mode == 9;
    BOOL private_file = mode == 2 || counter || mode == 4;
    BOOL staged = mode == 1 || mode == 2 || mode == 4;
    UNICODE_STRING name = {bytes, bytes, path};
    OBJECT_ATTRIBUTES attr;
    IO_STATUS_BLOCK io;
    FILE_ATTRIBUTE_TAG_INFO tag;
    WCHAR fs_name[32];
    NTSTATUS status;
    PSID sid = NULL;
    DWORD err = ERROR_SUCCESS, size, fs_flags;
    *out = INVALID_HANDLE_VALUE;
    if (mode < 0 || mode > 9 || mode == 6 || mode == 7 || !root || !bytes || path[0] == L'\\') return ERROR_INVALID_PARAMETER;

    if (private_file) {
        err = current_user_security(&security);
        if (err) goto done;
        sid = security.user.align.User.Sid;
    }
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                               root, private_file ? &security.sd : NULL);
    status = NtCreateFile(&file,
        (mode == 9 ? FILE_TRAVERSE | FILE_READ_ATTRIBUTES : input ? GENERIC_READ : counter ? GENERIC_READ | GENERIC_WRITE : GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES) |
        (mode == 4 ? GENERIC_READ : 0) |
        SYNCHRONIZE | (private_file ? READ_CONTROL : 0), &attr, &io, NULL,
        mode == 4 ? FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED :
        private_file ? FILE_ATTRIBUTE_NOT_CONTENT_INDEXED : FILE_ATTRIBUTE_NORMAL,
        (counter || mode == 5) ? FILE_SHARE_READ | FILE_SHARE_WRITE : input ? FILE_SHARE_READ : 0,
        input || counter ? FILE_OPEN : FILE_CREATE,
        (directory ? FILE_DIRECTORY_FILE : FILE_NON_DIRECTORY_FILE) |
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT |
        (staged ? FILE_DELETE_ON_CLOSE : 0), NULL, 0);
    if (!NT_SUCCESS(status)) {
        file = INVALID_HANDLE_VALUE;
        err = RtlNtStatusToDosError(status);
        goto done;
    }
    if (GetFileType(file) != FILE_TYPE_DISK) { err = ERROR_BAD_FILE_TYPE; goto done; }
    if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag, sizeof tag)) {
        err = GetLastError();
        goto done;
    }
    if ((tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !!(tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != directory) {
        err = ERROR_BAD_FILE_TYPE;
        goto done;
    }
    if (mode == 8) {
        BY_HANDLE_FILE_INFORMATION info;
        if (!GetFileInformationByHandle(file, &info)) { err = GetLastError(); goto done; }
        if (info.nNumberOfLinks != 1) { err = ERROR_BAD_FILE_TYPE; goto done; }
    }
    if (!input) {
        if (!GetVolumeInformationByHandleW(file, NULL, 0, NULL, NULL, &fs_flags,
                                            fs_name, ARRAYSIZE(fs_name))) {
            err = GetLastError();
            goto done;
        }
        if (wcscmp(fs_name, L"NTFS") || !(fs_flags & FILE_PERSISTENT_ACLS)) {
            err = ERROR_NOT_SUPPORTED;
            goto done;
        }
    }
    if (private_file) {
        PACL dacl = NULL;
        PSID owner = NULL;
        ACCESS_ALLOWED_ACE *ace = NULL;
        SECURITY_DESCRIPTOR_CONTROL control;
        DWORD revision;
        if (!(tag.FileAttributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)) {
            FILE_BASIC_INFO basic = {0};
            basic.FileAttributes = (tag.FileAttributes & ~FILE_ATTRIBUTE_NORMAL)
                                   | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
            if (!SetFileInformationByHandle(file, FileBasicInfo, &basic, sizeof basic) ||
                !GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag, sizeof tag)) {
                err = GetLastError();
                goto done;
            }
            if (!(tag.FileAttributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)) {
                err = ERROR_NOT_SUPPORTED;
                goto done;
            }
        }
        err = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                              &owner, NULL, &dacl, NULL, &actual);
        if (err != ERROR_SUCCESS) goto done;
        if (!GetSecurityDescriptorControl(actual, &control, &revision) ||
            !(control & SE_DACL_PROTECTED) || !owner || !EqualSid(owner, sid) ||
            !dacl || dacl->AceCount != 1 || !GetAce(dacl, 0, (void **)&ace) ||
            ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0 ||
            ace->Mask != FILE_ALL_ACCESS || !EqualSid(&ace->SidStart, sid)) {
            err = ERROR_ACCESS_DENIED;
            goto done;
        }
    }
    *out = file;
    file = INVALID_HANDLE_VALUE;
    err = ERROR_SUCCESS;
done:
    if (actual) LocalFree(actual);
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
    }
    return err;
}

DWORD rspa_open_disk_file(WCHAR drive, WCHAR *path, USHORT bytes, int mode, HANDLE *out)
{
    HANDLE root = NULL;
    DWORD err = local_root(drive, &root);
    if (!err) {
        if (!bytes && mode == 9) {
            /* A volume root cannot be renamed. Keep its verified native handle. */
            *out = root;
            root = NULL;
        } else if (!bytes && mode == 5) {
            *out = ReOpenFile(root, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            err = (*out == INVALID_HANDLE_VALUE) ? GetLastError() : ERROR_SUCCESS;
        } else {
            err = rspa_open_relative(root, path, bytes, mode, out);
        }
    }
    if (root) CloseHandle(root);
    return err;
}

NTSYSAPI NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
    PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

DWORD rspa_next_name(HANDLE dir, WCHAR *name, DWORD *length, DWORD *attributes)
{
    union { FILE_DIRECTORY_INFORMATION info; BYTE bytes[sizeof(FILE_DIRECTORY_INFORMATION) + 510]; } item;
    IO_STATUS_BLOCK io;
    NTSTATUS st = NtQueryDirectoryFile(dir, NULL, NULL, NULL, &io, &item, sizeof item,
        FileDirectoryInformation, TRUE, NULL, FALSE);
    DWORD result = ERROR_SUCCESS;
    if (st == (NTSTATUS)0x80000006L) {
        *length = 0; /* STATUS_NO_MORE_FILES */
    } else if (!NT_SUCCESS(st)) {
        result = RtlNtStatusToDosError(st);
    } else {
        ULONG size = item.info.FileNameLength;
        if (!size || size > 510 || size % 2 ||
            io.Information < offsetof(FILE_DIRECTORY_INFORMATION, FileName) + size) {
            result = ERROR_INVALID_DATA;
        } else {
            memcpy(name, item.info.FileName, size);
            *length = size / 2;
            *attributes = item.info.FileAttributes;
        }
    }
    SecureZeroMemory(&item, sizeof item);
    return result;
}

/* FileDispositionInfoEx with ON_CLOSE clears the create-time delete flag.
 * Unsupported filesystems fail closed and the kernel discards the new file. */
DWORD rspa_set_disposition(HANDLE file, int delete_file)
{
    if (delete_file) {
        FILE_DISPOSITION_INFO remove = {TRUE};
        return SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof remove)
            ? ERROR_SUCCESS : GetLastError();
    }
    FILE_DISPOSITION_INFO_EX info = {FILE_DISPOSITION_FLAG_ON_CLOSE};
    return SetFileInformationByHandle(file, FileDispositionInfoEx, &info, sizeof info)
        ? ERROR_SUCCESS : GetLastError();
}

/* Each name below is either a new tree root beneath a pinned directory, or
 * a new child of that uncommitted tree. All operations use the same transaction. */
DWORD rspa_create_transacted(HANDLE transaction, const WCHAR *path, BOOL directory, HANDLE *out)
{
    private_security security;
    DWORD err = current_user_security(&security);
    if (err) return err;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), &security.sd, FALSE};
    if (directory) {
        return CreateDirectoryTransactedW(NULL, path, &sa, transaction) ? 0 : GetLastError();
    }
    *out = CreateFileTransactedW(path, GENERIC_WRITE, 0, &sa, CREATE_NEW,
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL, transaction, NULL, NULL);
    return *out == INVALID_HANDLE_VALUE ? GetLastError() : 0;
}
