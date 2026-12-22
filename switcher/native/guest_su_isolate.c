/*
 * OneOS guest su mount-namespace isolator (Zygisk API v4 module).
 *
 * Runs inside each forked app child during preAppSpecialize (while the child
 * still holds UID 0 / CAP_SYS_ADMIN before Android drops privileges):
 *   - System / shell UIDs (< 10000), the OneOS guest manager
 *     (com.fahadali.oneos.guest), and packages granted guest root
 *     (PROCESS_GRANTED_ROOT from /data/adb/oneos/grants) keep /system/xbin/su.
 *   - All other app processes move into a private slave mount namespace and
 *     detach /system/xbin/su, /system/xbin (tmpfs), and /system/bin/su so
 *     non-granted apps see neither the root broker binary nor its tmpfs mount.
 *   - Requests DLCLOSE_MODULE_LIBRARY on every process so no module mapping
 *     remains resident after specialization.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <fcntl.h>
#include <jni.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static ino_t g_zygote_mnt_ino = 0;

static ino_t current_mnt_ino(void) {
    struct stat st;
    if (stat("/proc/self/ns/mnt", &st) == 0) return st.st_ino;
    return 0;
}

/* If unshare(CLONE_NEWNS) tears down a single-task intermediate mount namespace,
 * existing /dev/null fds opened in that namespace become detached ("/null") and
 * abort app_zygote's FileDescriptorTable::Restat ("Not allowlisted: /null").
 * Re-point any detached "/null" fd at the current namespace's /dev/null. */
static void repair_detached_null_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return;
    int dfd = dirfd(d);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char *end = NULL;
        long v = strtol(de->d_name, &end, 10);
        if (!end || *end != '\0' || v < 0 || v > 65535) continue;
        int fd = (int)v;
        if (fd == dfd) continue;
        char link_path[64], target[64];
        snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
        ssize_t n = readlink(link_path, target, sizeof(target) - 1);
        if (n != 5 || memcmp(target, "/null", 5) != 0) continue;
        int fl = fcntl(fd, F_GETFL);
        int fdfl = fcntl(fd, F_GETFD);
        int acc = (fl >= 0) ? (fl & O_ACCMODE) : O_RDWR;
        int nfd = open("/dev/null", acc | O_CLOEXEC);
        if (nfd < 0) continue;
        if (dup2(nfd, fd) == fd && fdfl >= 0) {
            (void)fcntl(fd, F_SETFD, fdfl);
        }
        close(nfd);
    }
    closedir(d);
}

#define ZYGISK_API_VERSION 4L
#define ZYGISK_OPT_DLCLOSE 1
#define ZYGISK_PROCESS_GRANTED_ROOT (1u << 0)

#define MANAGER_PKG "com.fahadali.oneos.guest"
#define MANAGER_PKG_LEN 24

typedef struct {
    jint *uid;
    jint *gid;
    jintArray *gids;
    jint *runtime_flags;
    jobjectArray *rlimits;
    jint *mount_external;
    jstring *se_info;
    jstring *nice_name;
    jstring *instruction_set;
    jstring *app_data_dir;
    jintArray *fds_to_ignore;
    jboolean *is_child_zygote;
    jboolean *is_top_app;
    jobjectArray *pkg_data_info_list;
    jobjectArray *whitelisted_data_info_list;
    jboolean *mount_data_dirs;
    jboolean *mount_storage_dirs;
} AppSpecializeArgsV4;

typedef struct ModuleAbi ModuleAbi;
typedef struct ApiTable ApiTable;

struct ModuleAbi {
    long api_version;
    void *impl;
    void (*preAppSpecialize)(void *impl, AppSpecializeArgsV4 *args);
    void (*postAppSpecialize)(void *impl, const AppSpecializeArgsV4 *args);
    void (*preServerSpecialize)(void *impl, void *args);
    void (*postServerSpecialize)(void *impl, const void *args);
};

struct ApiTable {
    void *impl;
    bool (*registerModule)(ApiTable *table, ModuleAbi *module);
    void (*hookJniNativeMethods)(JNIEnv *env, const char *className, JNINativeMethod *methods, int numMethods);
    void (*pltHookRegister)(dev_t dev, ino_t inode, const char *symbol, void *newFunc, void **oldFunc);
    void (*exemptFd)(int fd);
    bool (*pltHookCommit)(void);
    int (*connectCompanion)(void *impl);
    void (*setOption)(void *impl, int opt);
    int (*getModuleDir)(void *impl);
    uint32_t (*getFlags)(void *impl);
};

typedef struct {
    ApiTable *table;
    JNIEnv *env;
} IsolateState;

static IsolateState g_state;
static ModuleAbi g_abi;

static bool jstring_matches_manager(JNIEnv *env, jstring s, bool suffix_only) {
    if (!env || !s) return false;
    const char *utf = (*env)->GetStringUTFChars(env, s, NULL);
    if (!utf) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return false;
    }
    bool match = false;
    size_t len = strlen(utf);
    if (!suffix_only) {
        if (len == MANAGER_PKG_LEN && memcmp(utf, MANAGER_PKG, MANAGER_PKG_LEN) == 0) {
            match = true;
        } else if (len > MANAGER_PKG_LEN && utf[MANAGER_PKG_LEN] == ':' &&
                   memcmp(utf, MANAGER_PKG, MANAGER_PKG_LEN) == 0) {
            match = true;
        }
    } else {
        if (len > MANAGER_PKG_LEN && utf[len - MANAGER_PKG_LEN - 1] == '/' &&
            memcmp(utf + (len - MANAGER_PKG_LEN), MANAGER_PKG, MANAGER_PKG_LEN) == 0) {
            match = true;
        }
    }
    (*env)->ReleaseStringUTFChars(env, s, utf);
    return match;
}

static void on_pre_app_specialize(void *impl, AppSpecializeArgsV4 *args) {
    IsolateState *st = (IsolateState *)impl;
    if (!st || !st->table) return;

    /* Always unload after specialization so no mapping stays in any app. */
    if (st->table->setOption) {
        st->table->setOption(st->table->impl, ZYGISK_OPT_DLCLOSE);
    }

    if (!args || !args->uid) return;
    uint32_t uid = (uint32_t)(*args->uid);
    uint32_t app_id = uid % 100000u;
    if (app_id < 10000u) return;

    if (st->table->getFlags) {
        uint32_t flags = st->table->getFlags(st->table->impl);
        if (flags & ZYGISK_PROCESS_GRANTED_ROOT) return;
    }

    if (args->nice_name && jstring_matches_manager(st->env, *args->nice_name, false)) return;
    if (args->app_data_dir && jstring_matches_manager(st->env, *args->app_data_dir, true)) return;

    ino_t cur_ino = current_mnt_ino();
    int did_unshare = 0;
    int isolated = 0;
    if (g_zygote_mnt_ino != 0 && cur_ino != 0 && cur_ino != g_zygote_mnt_ino) {
        /* Zygote already placed this process (including app_zygote) in its own
         * private mount namespace; do not destroy it with a second unshare(). */
        isolated = 1;
    } else if (unshare(CLONE_NEWNS) == 0) {
        did_unshare = 1;
        isolated = 1;
    }
    if (isolated) {
        (void)mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL);
        (void)umount2("/system/xbin/su", MNT_DETACH);
        (void)umount2("/system/xbin", MNT_DETACH);
        (void)umount2("/system/bin/su", MNT_DETACH);
        if (access("/system/system_ext/bin/su", F_OK) == 0) {
            (void)umount2("/system/system_ext/bin/su", MNT_DETACH);
            (void)umount2("/system/system_ext/bin", MNT_DETACH);
        }
        if (access("/system_ext/bin/su", F_OK) == 0) {
            (void)umount2("/system_ext/bin/su", MNT_DETACH);
            (void)umount2("/system_ext/bin", MNT_DETACH);
        }
        if (did_unshare) repair_detached_null_fds();
    }
}

static void on_post_app_specialize(void *impl, const AppSpecializeArgsV4 *args) {
    (void)impl;
    (void)args;
    /* Zygote::SpecializeCommon runs its own unshare(CLONE_NEWNS) after our
     * preAppSpecialize unshare(), tearing down our intermediate mount ns and
     * turning ReopenOrDetach() /dev/null fds into detached "/null". Re-point
     * them at /dev/null now so app_zygote's Restat() sees allowlisted /dev/null. */
    repair_detached_null_fds();
}

static void on_pre_server_specialize(void *impl, void *args) {
    IsolateState *st = (IsolateState *)impl;
    (void)args;
    if (st && st->table && st->table->setOption) {
        st->table->setOption(st->table->impl, ZYGISK_OPT_DLCLOSE);
    }
}

static void on_post_server_specialize(void *impl, const void *args) {
    (void)impl;
    (void)args;
}

__attribute__((visibility("default")))
void zygisk_module_entry(void *table_ptr, JNIEnv *env) {
    ApiTable *table = (ApiTable *)table_ptr;
    if (!table || !table->registerModule) return;

    g_state.table = table;
    g_state.env = env;
    g_zygote_mnt_ino = current_mnt_ino();

    g_abi.api_version = ZYGISK_API_VERSION;
    g_abi.impl = &g_state;
    g_abi.preAppSpecialize = on_pre_app_specialize;
    g_abi.postAppSpecialize = on_post_app_specialize;
    g_abi.preServerSpecialize = on_pre_server_specialize;
    g_abi.postServerSpecialize = on_post_server_specialize;

    (void)table->registerModule(table, &g_abi);
}
