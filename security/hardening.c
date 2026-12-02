#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <limits.h>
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
    const int expected_identity = r == 10001 && e == r && s == r &&
                                  gr == 10001 && ge == gr && gs == gr;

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
        reject("non-root UID/GID 10001 and zero usable capabilities required");
}

/* procfs経由の環境変数・メモリ読み取りを抑止する。
 * getenv等の通常APIや任意コードによる直接参照は制限しない。 */
static void protect_memory(void) {
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L))
        fail("PR_SET_DUMPABLE");
    if (prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) != 0)
        reject("Dumpable must be 0");
}

/* 実際にopenが拒否されることを確認する。不存在は成功とみなさない。 */
static void denied(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0) {
        close(fd);
        reject(path);
    }
    if (errno != EACCES && errno != EPERM) fail(path);
}

#ifdef BUILD_PRELOAD

/* execでDumpableが戻るため、実アプリと同一プロセス内で再設定する。
 * glibcによる共有ライブラリのロードを前提とする。 */
__attribute__((constructor)) static void harden(void) {
    identity();
    protect_memory();
    denied("/proc/self/environ");
    denied("/proc/self/mem");
}

#else

/* 固定の読み取り許可リスト。ディレクトリ配下も読み取り可能となるため、
 * 許可領域に読み取りを禁止したい秘密情報を配置しないこと。 */
static const char *const required[] = {
    "/app", "/tmp", "/usr/bin", "/usr/local/bin", "/usr/lib", "/usr/local/lib"
};
static const char *const optional[] = {
    "/opt/venv", "/usr/sbin", "/usr/libexec", "/usr/share",
    "/usr/local/sbin", "/usr/local/libexec", "/usr/local/share",
    "/etc/ssl/certs", "/etc/ssl/openssl.cnf",
    "/etc/mime.types", "/etc/services", "/etc/protocols",
    "/etc/ld.so.cache", "/etc/nsswitch.conf", "/etc/resolv.conf",
    "/etc/hosts", "/etc/gai.conf", "/etc/host.conf", "/etc/localtime",
    "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"
};

static void add_read_rule(int rs, int fd, mode_t mode, const char *reason) {
    const struct landlock_path_beneath_attr rule = {
        .parent_fd = fd,
        .allowed_access = S_ISDIR(mode) ? READ_FS : LANDLOCK_ACCESS_FS_READ_FILE,
    };
    if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &rule, 0U))
        fail(reason);
}

/* Landlockはinodeに対して適用する。
 * 任意の例外パスが存在しない場合だけスキップする。 */
static void allow(int rs, const char *path, int may_absent) {
    int fd = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0 && may_absent && errno == ENOENT) return;
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) fail(path);

    add_read_rule(rs, fd, st.st_mode, path);
    close(fd);
}

#define READ_POLICY_DIR "/etc/hardened"
#define READ_POLICY_FILE "allow-read.conf"

enum { MAX_READ_POLICY_SIZE = 16 * 1024, MAX_READ_POLICY_PATHS = 64 };

/* 設定側で指定したパスは、リンクや別のマウントを経由させない。 */
static int open_policy_path(int dirfd, const char *path, int flags) {
    const struct open_how how = {
        .flags = (unsigned int)flags,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV,
    };
    return (int)syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
}

static struct stat policy_status(int fd) {
    struct stat st;
    if (fstat(fd, &st)) fail("stat additional read policy");
    if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
        reject("additional read policy must be root-owned and protected from writes");
    return st;
}

static int open_policy_directory(int parent, const char *name) {
    int fd = open_policy_path(parent, name, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) fail("open additional read policy directory");
    policy_status(fd);
    return fd;
}

static int is_application_path(const char *path) {
    const char *component;
    if (!strncmp(path, "/opt/", sizeof("/opt/") - 1))
        component = path + sizeof("/opt/") - 1;
    else if (!strncmp(path, "/etc/opt/", sizeof("/etc/opt/") - 1))
        component = path + sizeof("/etc/opt/") - 1;
    else
        return 0;

    for (const char *end = component; ; ++end) {
        if (*end != '/' && *end != '\0') continue;
        const size_t length = (size_t)(end - component);
        if (length == 0 || (length == 1 && component[0] == '.') ||
            (length == 2 && component[0] == '.' && component[1] == '.'))
            return 0;
        if (*end == '\0') return 1;
        component = end + 1;
    }
}

static void add_policy_path(int rs, int root, const char *path) {
    if (strlen(path) >= PATH_MAX || !is_application_path(path))
        reject("invalid additional read path");

    int fd = open_policy_path(root, path + 1, O_PATH | O_CLOEXEC);
    if (fd < 0) fail("open additional read path");
    struct stat st;
    if (fstat(fd, &st)) fail("stat additional read path");
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
        reject("additional read path must be a regular file or directory");
    add_read_rule(rs, fd, st.st_mode, "add additional read rule");
    close(fd);
}

static void read_policy(int rs, int root, int fd) {
    /* 上限より1バイト多く読み、切り詰めた設定を適用しない。 */
    char buffer[MAX_READ_POLICY_SIZE + 1];
    size_t size = 0;
    for (;;) {
        const ssize_t count = read(fd, buffer + size, sizeof buffer - size);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) fail("read additional read policy");
        if (count == 0) break;
        size += (size_t)count;
        if (size == sizeof buffer) reject("additional read policy is too large");
    }

    size_t start = 0;
    size_t paths = 0;
    for (size_t i = 0; i <= size; ++i) {
        if (i < size && buffer[i] != '\n') {
            const unsigned char byte = (unsigned char)buffer[i];
            if (byte < 32 || byte == 127)
                reject("control character in additional read policy");
            continue;
        }

        buffer[i] = '\0';
        if (i > start && buffer[start] != '#') {
            if (++paths > MAX_READ_POLICY_PATHS)
                reject("too many additional read paths");
            add_policy_path(rs, root, buffer + start);
        }
        start = i + 1;
    }
}

static void allow_additional_paths(int rs) {
    /* オプションの設定がない場合は従来の起動経路と同じシステムコールで進む。 */
    struct stat st;
    if (lstat(READ_POLICY_DIR, &st)) {
        if (errno == ENOENT) return;
        fail("find additional read policy directory");
    }
    if (!S_ISDIR(st.st_mode)) reject("invalid additional read policy directory");
    if (lstat(READ_POLICY_DIR "/" READ_POLICY_FILE, &st)) {
        if (errno == ENOENT) return;
        fail("find additional read policy");
    }

    int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (root < 0) fail("open additional read policy root");
    policy_status(root);
    int etc = open_policy_directory(root, "etc");
    int dir = open_policy_directory(etc, "hardened");
    close(etc);

    int fd = open_policy_path(dir, READ_POLICY_FILE,
                              O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) fail("open additional read policy");
    close(dir);
    st = policy_status(fd);
    if (!S_ISREG(st.st_mode))
        reject("additional read policy must be a regular file");
    read_policy(rs, root, fd);
    close(fd);
    close(root);
}

/* Azure実測水準のABI 3以上を要求する。
 * 読み取りのみ制御し、書き込み・実行の独自制限は設けない。
 * REFERはLandlockの仕様により既定で拒否される。 */
static void landlock(void) {
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0U,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) fail("Landlock ABI detection");
    if (abi < 3) reject("Landlock ABI >= 3 required");

    struct landlock_ruleset_attr attr = { .handled_access_fs = READ_FS };
    int rs = (int)syscall(SYS_landlock_create_ruleset,
                          &attr, sizeof(attr.handled_access_fs), 0U);
    if (rs < 0) fail("landlock_create_ruleset");

    for (size_t i = 0; i < sizeof required / sizeof *required; ++i)
        allow(rs, required[i], 0);
    for (size_t i = 0; i < sizeof optional / sizeof *optional; ++i)
        allow(rs, optional[i], 1);
    allow_additional_paths(rs);

    if (syscall(SYS_landlock_restrict_self, rs, 0U))
        fail("landlock_restrict_self");
    close(rs);

    denied("/etc/passwd");
    denied("/proc/self/environ");
    denied("/proc/self/mem");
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
    if (close_range(3, ~0U, 0))
        fail("close_range");

    landlock();
    verify_preload(argv[1]);

    /* Landlockを継承し、実アプリ内でDumpableを再設定する。 */
    if (setenv("LD_PRELOAD", PRELOAD, 1)) fail("setenv");
    execv(argv[1], argv + 1);
    fail("exec application");
}

#endif