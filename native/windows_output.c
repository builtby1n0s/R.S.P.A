#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000003
#include <windows.h>
#include <aclapi.h>
#include <winternl.h>

/* All files start with deletion armed in the create operation. No secret is
 * written until the filesystem has returned the expected protected DACL. */
DWORD rspa_open_disk_file(WCHAR *path, USHORT bytes, int mode, HANDLE *out)
{
    HANDLE token = NULL;
    HANDLE file = INVALID_HANDLE_VALUE;
    PSECURITY_DESCRIPTOR actual = NULL;
    SECURITY_DESCRIPTOR sd;
    BOOL input = mode == 0, private_file = mode == 2;
    UNICODE_STRING name = {bytes, bytes, path};
    OBJECT_ATTRIBUTES attr;
    IO_STATUS_BLOCK io;
    FILE_ATTRIBUTE_TAG_INFO tag;
    WCHAR fs_name[32];
    NTSTATUS status;
    union { TOKEN_USER align; BYTE data[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } user;
    union { ACL align; BYTE data[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE]; } acl;
    PSID sid = NULL;
    DWORD err = ERROR_SUCCESS, size, fs_flags;
    *out = INVALID_HANDLE_VALUE;

    if (private_file) {
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
            err = GetLastError();
            if (err != ERROR_NO_TOKEN) goto done;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
                err = GetLastError();
                goto done;
            }
        }
        if (!GetTokenInformation(token, TokenUser, &user, sizeof user, &size)) {
            err = GetLastError();
            goto done;
        }
        sid = user.align.User.Sid;
        if (!InitializeAcl(&acl.align, sizeof acl, ACL_REVISION) ||
            !AddAccessAllowedAce(&acl.align, ACL_REVISION, FILE_ALL_ACCESS, sid) ||
            !InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
            !SetSecurityDescriptorOwner(&sd, sid, FALSE) ||
            !SetSecurityDescriptorDacl(&sd, TRUE, &acl.align, FALSE) ||
            !SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
            err = GetLastError();
            goto done;
        }
    }
    InitializeObjectAttributes(&attr, &name, OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                               NULL, private_file ? &sd : NULL);
    status = NtCreateFile(&file,
        (input ? GENERIC_READ : GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES) |
        SYNCHRONIZE | (private_file ? READ_CONTROL : 0), &attr, &io, NULL,
        private_file ? FILE_ATTRIBUTE_NOT_CONTENT_INDEXED : FILE_ATTRIBUTE_NORMAL,
        input ? FILE_SHARE_READ : 0, input ? FILE_OPEN : FILE_CREATE,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT |
        (input ? 0 : FILE_DELETE_ON_CLOSE), NULL, 0);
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
    if (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) {
        err = ERROR_BAD_FILE_TYPE;
        goto done;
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
    if (token) CloseHandle(token);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return err;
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
