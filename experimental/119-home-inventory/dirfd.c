// Linux scratch-fixture primitives only. No pathname entry point or fallback.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

// Keep the metadata predicate testable with synthetic UIDs.
int directory_owner_allowed(uid_t owner, uid_t caller, int require_owner) {
    return caller != 0 && (owner == caller || (!require_owner && owner == 0));
}

// 0 = qualified, 1 = unsafe ownership/mode, 2 = unsupported profile.
int qualify_directory(int fd, int require_owner) {
    struct stat st;
    struct statfs fs;
    int flags = 0;
    if (geteuid() == 0 || fstat(fd, &st) || !S_ISDIR(st.st_mode)) return 2;
    if (!directory_owner_allowed(st.st_uid, geteuid(), require_owner) ||
        !st.st_nlink || (st.st_mode & 0022)) return 1;
    if (fstatfs(fd, &fs) || fs.f_type != EXT4_SUPER_MAGIC ||
        ioctl(fd, FS_IOC_GETFLAGS, &flags) ||
        (flags & (FS_CASEFOLD_FL | FS_ENCRYPT_FL))) return 2;
    // Refuse even a restrictive extended ACL in this narrow profile.
    if (fgetxattr(fd, "system.posix_acl_access", NULL, 0) >= 0 ||
        errno != ENODATA) return 2;
    return 0;
}

int open_component(int parent, const char *bytes, size_t length) {
    char name[NAME_MAX + 1];
    if (!bytes || !length || length > NAME_MAX ||
        memchr(bytes, '/', length) || memchr(bytes, 0, length) ||
        (length == 1 && bytes[0] == '.') ||
        (length == 2 && bytes[0] == '.' && bytes[1] == '.')) {
        errno = EINVAL;
        return -1;
    }
    memcpy(name, bytes, length);
    name[length] = 0;
    const struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV |
                   RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS
    };
    return (int)syscall(SYS_openat2, parent, name, &how, sizeof how);
}
