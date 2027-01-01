#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#ifdef BUILD_COMPONENT
#include <linux/magic.h>
#include <sys/vfs.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PRELOAD "/usr/local/lib/hardened/hardening.so"
#define READ_FS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)

/* Azureはamd64、Apple Siliconでのローカル検証はarm64。 */
#if defined(__x86_64__)
#define LOADER "/lib64/ld-linux-x86-64.so.2"
#elif defined(__aarch64__)
#define LOADER "/lib/ld-linux-aarch64.so.1"
#else
#error "Unsupported architecture: amd64 or arm64 required"
#endif

/* 保護失敗時はアプリを起動しない。秘密・引数はログに出さない。 */
_Noreturn static void fail(const char *reason) {
    int err = errno;
    dprintf(2, "[hardening] FAIL: %s (errno=%d, %s)\n",
            reason, err, strerror(err));
    _exit(78);
}

/* システムコール以外の検証失敗では、無関係なerrnoを表示しない。 */
_Noreturn static void reject(const char *reason) {
    dprintf(2, "[hardening] FAIL: %s\n", reason);
    _exit(78);
}

/* 非rootかつ使用可能なCapabilityがないことを確認し、
 * procfsのアクセス制限を特権で迂回できないようにする。 */
static void identity(void) {
    uid_t r, e, s;
    gid_t gr, ge, gs;
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct c[2] = {0};

    if (getresuid(&r, &e, &s)) fail("getresuid");
    if (getresgid(&gr, &ge, &gs)) fail("getresgid");
    if (syscall(SYS_capget, &h, c)) fail("capget");
    /* Keep the fixed runtime UID for the original images. Components use
     * the consuming image's non-root account, including distroless UIDs. */
#ifdef BUILD_COMPONENT
    const int valid_ids = r != 0 && gr != 0;
    const char *identity_error = "non-root UID/GID and zero usable capabilities required";
#else
    const int valid_ids = r == 10001 && gr == 10001;
    const char *identity_error = "non-root UID/GID 10001 and zero usable capabilities required";
#endif
    const int expected_identity = valid_ids && e == r && s == r && ge == gr && gs == gr;

    /* Azureが残す継承可能Capabilityだけを破棄し、結果をカーネルから再取得する。 */
    if (expected_identity &&
        !c[0].effective && !c[1].effective &&
        !c[0].permitted && !c[1].permitted &&
        (c[0].inheritable || c[1].inheritable)) {
        c[0].inheritable = 0;
        c[1].inheritable = 0;
        if (syscall(SYS_capset, &h, c)) fail("capset clear inheritable");
        if (syscall(SYS_capget, &h, c)) fail("capget after clearing inheritable");
    }

    if (!expected_identity ||
        c[0].effective || c[1].effective ||
        c[0].permitted || c[1].permitted ||
        c[0].inheritable || c[1].inheritable)
        reject(identity_error);
}

/* procfs経由の環境変数・メモリ読み取りを抑止する。
 * getenv等の通常APIや任意コードによる直接参照は制限しない。 */
static void protect_memory(void) {
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L))
        fail("PR_SET_DUMPABLE");
}

#ifdef BUILD_PRELOAD

/* execでDumpableが戻るため、実アプリと同一プロセス内で再設定する。
 * glibcによる共有ライブラリのロードを前提とする。 */
__attribute__((constructor)) static void harden(void) {
    identity();
    protect_memory();
}

#else

/* 固定の読み取り許可リスト。ディレクトリ配下も読み取り可能となるため、
 * 許可領域に読み取りを禁止したい秘密情報を配置しないこと。 */
static const char *const required[] = {
#ifndef BUILD_COMPONENT
    "/app",
#endif
    "/tmp", "/usr/bin", "/usr/local/bin", "/usr/lib", "/usr/local/lib"
};
static const char *const optional[] = {
#ifdef BUILD_COMPONENT
    "/app",
#endif
#if defined(BUILD_AMAZON_LINUX) || defined(BUILD_COMPONENT)
    "/usr/lib64", "/etc/pki/tls/cert.pem", "/etc/pki/tls/certs",
    "/etc/pki/tls/openssl.cnf", "/etc/pki/tls/openssl.d",
#endif
    "/opt/venv", "/usr/sbin", "/usr/libexec", "/usr/share",
    "/usr/local/sbin", "/usr/local/libexec", "/usr/local/share",
    "/etc/ssl/certs", "/etc/ssl/openssl.cnf",
    "/etc/mime.types", "/etc/services", "/etc/protocols",
    "/etc/ld.so.cache", "/etc/nsswitch.conf", "/etc/resolv.conf",
    "/etc/hosts", "/etc/gai.conf", "/etc/host.conf", "/etc/localtime",
    "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"
};

#ifdef BUILD_COMPONENT
/* Docker Desktop may expose host files through a stacked fakeowner mount.
 * The lower file can be denied even with a rule on the visible inode.
 * Test only that filesystem, only for an explicit grant, without reading data.
 * Landlock is irreversible, so the check runs in a short-lived child. */
#define FAKEOWNER_MAGIC 0x6a656a63
static int incompatible_share;

static int share_denied(int rs, const char *path) {
    const int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY;
    int fd = open(path, flags);
    if (fd < 0) return 0; /* Ordinary file permissions are independent. */
    close(fd);

    pid_t child = fork();
    if (child < 0) fail("fork for shared mount check");
    if (!child) {
        if (syscall(SYS_landlock_restrict_self, rs, 0U)) _exit(78);
        int probe = open(path, flags);
        _exit(probe < 0 && errno == EACCES ? 1 : 0);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) fail("wait for shared mount check");
    if (!WIFEXITED(status) || WEXITSTATUS(status) > 1)
        reject("shared mount check failed");
    return WEXITSTATUS(status);
}
#endif

/* Landlockはinodeに対して適用する。
 * 任意の例外パスが存在しない場合だけスキップする。 */
static void allow(int rs, const char *path, int may_absent) {
    const char *label = path;
#ifdef BUILD_COMPONENT
    /* A fixed, operator-selected variable names one application path. Never
     * parse its contents as policy lines or print its value in diagnostics. */
    if (!strncmp(path, "optional:", 9)) {
        path += 9;
        if (*path != '/') reject("absolute optional path required");
        may_absent = 1;
    }
    const int from_env = !strncmp(path, "env:", 4);
    if (from_env) {
        const char *key = path + 4;
        if (!*key || strchr(key, '=') || strpbrk(key, " \t/"))
            reject("invalid path variable name");
        path = getenv(key);
        if (!path || !*path) return;
        may_absent = 1;
    }
#endif
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0 && may_absent && errno == ENOENT) return;
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) fail(label);
#ifdef BUILD_COMPONENT
    struct statfs fs;
    if (fstatfs(fd, &fs)) fail(label);
    if (from_env) {
        struct stat root;
        if (stat("/", &root)) fail(label);
        if ((st.st_dev == root.st_dev && st.st_ino == root.st_ino) ||
            fs.f_type == PROC_SUPER_MAGIC)
            reject("path variable cannot grant root or procfs access");
    }
#endif

    struct landlock_path_beneath_attr rule = {
        .parent_fd = fd,
        .allowed_access = S_ISDIR(st.st_mode)
            ? READ_FS : LANDLOCK_ACCESS_FS_READ_FILE
    };
    if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &rule, 0U))
        fail(label);
#ifdef BUILD_COMPONENT
    if (!incompatible_share && fs.f_type == FAKEOWNER_MAGIC &&
        (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode)))
        incompatible_share = share_denied(rs, path);
#endif
    close(fd);
}

static void allow_additional_paths(int rs) {
    FILE *policy = fopen("/etc/hardened/allow-read.conf", "re");
    if (!policy) {
        if (errno == ENOENT) return;
        fail("open additional read policy");
    }

    char *line = NULL;
    size_t capacity = 0;
    ssize_t count;

    while ((count = getline(&line, &capacity, policy)) >= 0) {
        size_t length = (size_t)count;
        if (memchr(line, '\0', length)) reject("NUL in additional read policy");
        if (length && line[length - 1] == '\n') {
            --length;
            if (length && line[length - 1] == '\r') --length;
        }
        line[length] = '\0';
        if (length && line[0] != '#') allow(rs, line, 0);
    }
    if (!feof(policy)) fail("read additional read policy");
    free(line);
    fclose(policy);
}

/* ABI 3未満ではファイル読み取りの制限を適用しない。
 * REFERはLandlockの仕様により既定で拒否される。 */
static void landlock(void) {
    const long abi = syscall(SYS_landlock_create_ruleset, NULL, 0U,
                             LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0 && errno != ENOSYS && errno != EOPNOTSUPP)
        fail("Landlock ABI detection");
    if (abi < 3) {
        dprintf(STDOUT_FILENO,
                "[hardening] WARN: Landlock ABI 3 unavailable; file read restrictions disabled\n");
        return;
    }

    struct landlock_ruleset_attr attr = { .handled_access_fs = READ_FS };
    int rs = (int)syscall(SYS_landlock_create_ruleset,
                          &attr, sizeof(attr.handled_access_fs), 0U);
    if (rs < 0) fail("landlock_create_ruleset");

    for (size_t i = 0; i < sizeof required / sizeof *required; ++i)
        allow(rs, required[i], 0);
    for (size_t i = 0; i < sizeof optional / sizeof *optional; ++i)
        allow(rs, optional[i], 1);
    allow_additional_paths(rs);

#ifdef BUILD_COMPONENT
    if (incompatible_share) {
        close(rs);
        dprintf(STDOUT_FILENO,
                "[hardening] WARN: Landlock denied an allowed shared mount; file read restrictions disabled\n");
        return;
    }
#endif
    if (syscall(SYS_landlock_restrict_self, rs, 0U))
        fail("landlock_restrict_self");
    close(rs);
}

/* glibc標準の--listで依存関係とpreloadの解決を確認する。
 * 検証用の環境変数だけを渡し、出力に含まれるメモリアドレスは記録しない。
 * constructorの実行や実execでのロードを絶対保証する検査ではない。 */
static void verify_preload(const char *target) {
    int p[2];
    if (pipe2(p, O_CLOEXEC)) fail("pipe2");

    pid_t pid = fork();
    if (pid < 0) fail("fork");
    if (pid == 0) {
        close(p[0]);
        if (dup2(p[1], 1) < 0 || dup2(p[1], 2) < 0) _exit(78);
        close(p[1]);
        char *const args[] = {LOADER, "--list", (char *)target, NULL};
        char *const env[] = {"LD_PRELOAD=" PRELOAD, "LANG=C", NULL};
        execve(LOADER, args, env);
        _exit(78);
    }

    close(p[1]);
    FILE *f = fdopen(p[0], "r");
    if (!f) fail("fdopen");

    char *line = NULL;
    size_t n = 0;
    int found = 0, bad = 0, status;

    while (getline(&line, &n, f) >= 0) {
        char *s = line + strspn(line, " \t");
        if (!strncmp(s, PRELOAD, sizeof(PRELOAD) - 1) &&
            s[sizeof(PRELOAD) - 1] == ' ')
            found = 1;
        if (strstr(s, "ERROR:") || strstr(s, "not found"))
            bad = 1;
    }

    int read_error = ferror(f);
    free(line);
    fclose(f);

    if (waitpid(pid, &status, 0) != pid) fail("waitpid loader");
    if (!WIFEXITED(status)) reject("glibc loader terminated abnormally");
    if (WEXITSTATUS(status) != 0) {
        dprintf(2, "[hardening] loader exit code: %d\n", WEXITSTATUS(status));
        reject("glibc loader execution failed");
    }
    if (read_error) reject("glibc loader output read failed");
    if (bad) reject("glibc dependency resolution failed");
    if (!found) reject("glibc preload not resolved");
}

/* close_range がないカーネルでは、実際に開いている FD だけを閉じる。 */
static void close_inherited_fds(void) {
    if (close_range(3, ~0U, 0) == 0) return;
    if (errno != ENOSYS) fail("close_range");

    DIR *fds = opendir("/proc/self/fd");
    if (!fds) fail("open /proc/self/fd");
    const int scan_fd = dirfd(fds);
    if (scan_fd < 0) fail("dirfd /proc/self/fd");

    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(fds);
        if (!entry) {
            if (errno) fail("read /proc/self/fd");
            break;
        }

        char *end;
        const long fd = strtol(entry->d_name, &end, 10);
        if (end == entry->d_name || *end || fd < 3 || fd > INT_MAX || fd == scan_fd)
            continue;
        if (close((int)fd)) fail("close inherited fd");
    }

    if (closedir(fds)) fail("close /proc/self/fd");
}

int main(int argc, char **argv) {
    if (argc < 2 || argv[1][0] != '/')
        reject("absolute executable CMD required");

    identity();
    protect_memory();

    /* 権限昇格・コアダンプ・Landlock適用前のFD経由の読み取りを抑止する。 */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L))
        fail("PR_SET_NO_NEW_PRIVS");
    if (setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}))
        fail("RLIMIT_CORE");
    close_inherited_fds();

    landlock();
    verify_preload(argv[1]);

    /* Landlockを継承し、実アプリ内でDumpableを再設定する。 */
    if (setenv("LD_PRELOAD", PRELOAD, 1)) fail("setenv");
    execv(argv[1], argv + 1);
    fail("exec application");
}

#endif