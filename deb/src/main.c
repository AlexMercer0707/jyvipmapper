/*
 * jyvipmapper — 佳影游戏厅2 (com.zjx.ldys3) 2.16.54 / iOS 15 rootless (Dopamine) 解锁守护进程
 *
 * 不做注入、不改 App、不改 daemon；全部动作基于对 2.16.54 二进制的逆向结论：
 *   1. SpringBoardService.dylib 内嵌 2096-bit RSA 公钥（406 字节 base64，含 CR），
 *      用它对登录接口响应里的 `t` 字段做 RS256 验签。本程序把该公钥原地替换成自己的公钥（同长度），
 *      原文件备份为 SpringBoardService.dylib.jyvip.bak；替换后按原签名结构重算 CodeDirectory 页哈希，
 *      否则 amfid 会以 code signature invalid 拒绝加载，SpringBoard 会陷入崩溃循环（卡注销转圈）。
 *   2. SpringBoardService 读取 NSUserDefaults suite `ldys3Settings` 的 `ldys3_apiHost`（默认 https://wkwk.xor.moe）。
 *      本程序把它改成 http://127.0.0.1:1203 并杀掉 cfprefsd 让其从磁盘重载。
 *   3. 本程序在 127.0.0.1:1203 起 HTTP 服务，用内置私钥签发 RS256 JWT 作为登录响应；
 *      同时给 /f（ldysdaemon 后门轮询）回 {"has":false}，不下发任何命令。
 *   4. 通过 CFNotificationCenterGetDistributedCenter 向 com.zjx.springboard.xpc.server 发
 *      {"task":"ping","replyServerName":"com.jy.vipmapper.reply"}；SpringBoardService 在未登录时会自动
 *      POST /v3/user/login_or_register_with_id，拿到 JWT 验签通过即写入 loggedIn/expireTime。
 *
 * 纯 C + CoreFoundation + Security，arm64 iOS 15，无私有框架依赖（分布式通知中心用 dlsym 取）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdarg.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <pthread.h>
#include <dlfcn.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/sysctl.h>

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include "keys.h"

extern char **environ;

/* ------------------------------------------------------------------ 常量 */

#define JB_ROOT            "/var/jb"
#define kDylibPath         "/var/jb/Library/MobileSubstrate/DynamicLibraries/SpringBoardService.dylib"
#define kBackupPath        "/var/jb/Library/MobileSubstrate/DynamicLibraries/SpringBoardService.dylib.jyvip.bak"
#define kPrefsPath         "/var/mobile/Library/Preferences/ldys3Settings.plist"
#define kPrefsDomainKey    "ldys3_apiHost"
#define kApiHostValue      "http://127.0.0.1:1203"
#define kMockPort          1203

#define kSpringBoardServer "com.zjx.springboard.xpc.server"
#define kReplyChannel      "com.jy.vipmapper.reply"
#define kSpringBoardMsg    "com.zjx.springboard.message"

#define kExpireUnix        4102444800LL     /* 2100-01-01 00:00:00 UTC */
#define kExpireString      "2099-12-31 23:59:59"
#define kUserName          "JYVIP"
#define kVipType           "svip"
#define kVipThreshold      0x66ac1394LL      /* SpringBoardService 判定 VIP 的时间戳下限 */

#define kPathLen  512
#define kBodyLen  4096
#define kReqLen   16384

/* ------------------------------------------------------------------ 全局状态 */

static volatile long long g_expire = 0;
static volatile long  g_login_served = 0;
static volatile int   g_server_running = 0;
static volatile int   g_need_respring = 0;
static volatile int   g_server_fd = -1;

/* ------------------------------------------------------------------ 日志 */

static void jlog(const char *fmt, ...)
{
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    char ts[32];
    strftime(ts, sizeof(ts), "%m-%d %H:%M:%S", &tmv);
    printf("[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* ------------------------------------------------------------------ base64 */

static size_t b64url_enc(const uint8_t *in, size_t n, char *out)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0, i = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
    } else if (n - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
    }
    out[o] = 0;
    return o;
}

static int b64_dec(const char *s, uint8_t *out, size_t outcap, size_t *outlen)
{
    uint32_t val = 0;
    int valb = -8;
    size_t o = 0;
    for (const char *p = s; *p; p++) {
        int c = (unsigned char)*p, d;
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        else if (c == '=') break;
        else continue;                     /* 跳过 \r \n 空白 */
        val = (val << 6) | (uint32_t)d;
        valb += 6;
        if (valb >= 0) {
            if (o >= outcap) return -1;
            out[o++] = (uint8_t)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    *outlen = o;
    return 0;
}

/* ------------------------------------------------------------------ 文件工具 */

static uint8_t *read_whole_file(const char *path, size_t *len)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return NULL; }
    size_t n = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(n ? n : 1);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, buf + off, n - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    close(fd);
    if (off != n) { free(buf); return NULL; }
    *len = n;
    return buf;
}

static int write_file_atomic(const char *path, const uint8_t *buf, size_t len,
                             mode_t mode, uid_t uid, gid_t gid)
{
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.jyvip.tmp.%d", path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode ? mode : 0644);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) { close(fd); unlink(tmp); return -1; }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) { /* 忽略 */ }
    close(fd);
    chmod(tmp, mode ? mode : 0644);
    if (chown(tmp, uid, gid) != 0) { /* 非 root 时忽略 */ }
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

static void ensure_parent_dir(const char *path)
{
    char dir[600];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return;
    *slash = 0;
    struct stat st;
    if (stat(dir, &st) == 0) return;
    char cmd[700];
    snprintf(cmd, sizeof(cmd), "%s", dir);
    /* 逐级建目录 */
    for (char *p = cmd + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            mkdir(cmd, 0755);
            *p = '/';
        }
    }
    mkdir(cmd, 0755);
}

/* ------------------------------------------------------------------ 子进程 */

static int run_cmd(char *const argv[], int *status_out)
{
    pid_t pid = 0;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return -1;
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) break;
    }
    if (status_out) *status_out = st;
    return 0;
}

static void killall_proc(const char *name)
{
    int st = -1;
    char *a1[] = { (char *)"/usr/bin/killall", (char *)"-9", (char *)name, NULL };
    if (run_cmd(a1, &st) != 0 || st != 0) {
        char *a2[] = { (char *)"/var/jb/usr/bin/killall", (char *)"-9", (char *)name, NULL };
        run_cmd(a2, &st);
    }
}

/* 读取当前 SpringBoard 进程 PID（无则返回 0），用于注销后判断是否陷入崩溃循环 */
static pid_t springboard_pid(void)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || sz == 0) return 0;
    size_t alloc = sz + 8192;
    uint8_t *buf = (uint8_t *)malloc(alloc);
    if (!buf) return 0;
    size_t got = alloc;
    if (sysctl(mib, 4, buf, &got, NULL, 0) != 0) { free(buf); return 0; }
    size_t cnt = got / sizeof(struct kinfo_proc);
    struct kinfo_proc *kp = (struct kinfo_proc *)buf;
    pid_t found = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(kp[i].kp_proc.p_comm, "SpringBoard") == 0) {
            found = kp[i].kp_proc.p_pid;
            break;
        }
    }
    free(buf);
    return found;
}

/* ------------------------------------------------------------------ 代码签名页哈希重算
 *
 * SpringBoardService.dylib 是 ldid 伪签名：SuperBlob 里只有 CodeDirectory(SHA-1)、
 * 备用 CodeDirectory(SHA-256) 与 Requirements，没有 CMS 证书链。
 * 原地改掉 406 字节公钥后，CodeDirectory 中按 4KB 页算出的哈希全部失效，
 * amfid 会以 code signature invalid 拒绝加载 -> SpringBoard 被 dyld 终止 -> launchd 反复拉起 -> 卡注销转圈。
 * 这里保留原有 identifier / requirements / CD 结构，只把每个 CodeDirectory 的页哈希重算写回原槽位，
 * 等价于对修改后的文件重新做了一次伪签名；amfid 侧看到的就是签名有效的二进制。
 */

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_be64(const uint8_t *p)
{
    return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4);
}

static int macho_rehash_slice(uint8_t *buf, size_t slice_off, size_t slice_size,
                              int write_back, int *cd_out, int *pages_out)
{
    if (slice_size < 32) return -1;
    uint8_t *h = buf + slice_off;
    if (rd_le32(h) != 0xfeedfacf) return -2;            /* 只处理 arm64 MH_MAGIC_64 */
    uint32_t ncmds = rd_le32(h + 16);
    uint32_t sizeofcmds = rd_le32(h + 20);
    if ((uint64_t)32 + sizeofcmds > slice_size || ncmds > 4096) return -3;

    uint32_t sig_off = 0, sig_size = 0;
    size_t pos = 32;
    uint64_t lc_end = 32 + (uint64_t)sizeofcmds;
    for (uint32_t i = 0; i < ncmds; i++) {
        if (pos + 8 > lc_end || pos + 8 > slice_size) return -3;
        uint32_t cmd = rd_le32(h + pos);
        uint32_t csz = rd_le32(h + pos + 4);
        if (csz < 8 || pos + csz > lc_end || pos + csz > slice_size) return -3;
        if (cmd == 0x1d && csz >= 16) {                 /* LC_CODE_SIGNATURE */
            sig_off = rd_le32(h + pos + 8);
            sig_size = rd_le32(h + pos + 12);
        }
        pos += csz;
    }
    if (!sig_off || sig_size < 12 || (uint64_t)sig_off + sig_size > slice_size) return -4;

    uint8_t *sb = h + sig_off;
    if (rd_be32(sb) != 0xfade0cc0) return -5;           /* CSMAGIC_EMBEDDED_SIGNATURE */
    uint32_t count = rd_be32(sb + 8);
    if (count == 0 || count > 16 || 12 + (uint64_t)count * 8 > sig_size) return -5;

    int cds = 0, pages_total = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t boff = rd_be32(sb + 12 + i * 8 + 4);
        if ((uint64_t)boff + 44 > sig_size) continue;
        uint8_t *cd = sb + boff;
        if (rd_be32(cd) != 0xfade0c02) continue;        /* 只处理 CodeDirectory */
        uint32_t cdlen = rd_be32(cd + 4);
        uint32_t hashOff = rd_be32(cd + 16);
        uint32_t nSpecial = rd_be32(cd + 24);
        uint32_t nCode = rd_be32(cd + 28);
        uint32_t codeLimit = rd_be32(cd + 32);
        uint8_t hashSize = cd[36];
        uint8_t hashType = cd[37];
        uint8_t pageShift = cd[39];
        if (cdlen < 44 || cdlen > sig_size - boff) return -6;
        if (hashSize == 0 || nCode == 0) return -7;
        if ((uint64_t)hashOff + (uint64_t)nCode * hashSize > cdlen) return -7;
        if ((uint64_t)nSpecial * hashSize > hashOff) return -7;
        if (codeLimit > slice_size || codeLimit > sig_off) return -7;   /* 签名区不得被页哈希覆盖 */
        if (pageShift < 12 || pageShift > 16) return -8;
        if (hashType != 1 && hashType != 2 && hashType != 3) return -8;
        if (hashType == 1 && hashSize != 20) return -8;
        if ((hashType == 2 || hashType == 3) && hashSize > 32) return -8;

        size_t page = (size_t)1 << pageShift;
        for (uint32_t pg = 0; pg < nCode; pg++) {
            size_t start = (size_t)pg * page;
            size_t len = start < codeLimit ? codeLimit - start : 0;
            if (len > page) len = page;
            uint8_t dig[CC_SHA256_DIGEST_LENGTH];
            uint8_t *dst = cd + hashOff + (size_t)pg * hashSize;
            if (hashType == 1) {
                CC_SHA1(h + start, (CC_LONG)len, dig);
            } else {
                CC_SHA256(h + start, (CC_LONG)len, dig);
            }
            if (write_back) {
                memcpy(dst, dig, hashSize);
            } else if (memcmp(dst, dig, hashSize) != 0) {
                return -9;
            }
        }
        cds++;
        pages_total += (int)nCode;
    }
    if (cds == 0) return -10;
    if (cd_out) *cd_out = cds;
    if (pages_out) *pages_out = pages_total;
    return 0;
}

/* write_back=1：重算并写回 buffer；write_back=0：只校验当前哈希是否与内容一致 */
static int macho_rehash(uint8_t *buf, size_t n, int write_back, int *cd_out, int *pages_out)
{
    int cds = 0, pages = 0;
    if (n < 8) return -1;
    uint32_t magic = rd_be32(buf);
    if (magic == 0xcafebabe) {                          /* FAT_MAGIC（大端） */
        uint32_t nfat = rd_be32(buf + 4);
        if (nfat == 0 || nfat > 8 || 8 + (uint64_t)nfat * 20 > n) return -2;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *a = buf + 8 + (size_t)i * 20;
            uint32_t off = rd_be32(a + 8);
            uint32_t sz = rd_be32(a + 12);
            if ((uint64_t)off + sz > n) return -2;
            int c = 0, p = 0;
            int rc = macho_rehash_slice(buf, off, sz, write_back, &c, &p);
            if (rc != 0) return rc;
            cds += c;
            pages += p;
        }
        if (cd_out) *cd_out = cds;
        if (pages_out) *pages_out = pages;
        return 0;
    }
    if (magic == 0xcafebabf) {                          /* FAT_MAGIC_64（大端） */
        uint32_t nfat = rd_be32(buf + 4);
        if (nfat == 0 || nfat > 8 || 8 + (uint64_t)nfat * 32 > n) return -2;
        for (uint32_t i = 0; i < nfat; i++) {
            const uint8_t *a = buf + 8 + (size_t)i * 32;
            uint64_t off = rd_be64(a + 8);
            uint64_t sz = rd_be64(a + 16);
            if (off + sz > n) return -2;
            int c = 0, p = 0;
            int rc = macho_rehash_slice(buf, (size_t)off, (size_t)sz, write_back, &c, &p);
            if (rc != 0) return rc;
            cds += c;
            pages += p;
        }
        if (cd_out) *cd_out = cds;
        if (pages_out) *pages_out = pages;
        return 0;
    }
    int c = 0, p = 0;                                   /* 单架构 Mach-O */
    int rc = macho_rehash_slice(buf, 0, n, write_back, &c, &p);
    if (rc != 0) return rc;
    if (cd_out) *cd_out = c;
    if (pages_out) *pages_out = p;
    return 0;
}

static int verify_dylib_signature(void)
{
    size_t n = 0;
    uint8_t *d = read_whole_file(kDylibPath, &n);
    if (!d) return -1;
    int cds = 0, pages = 0;
    int rc = macho_rehash(d, n, 0, &cds, &pages);
    free(d);
    return rc == 0 ? 0 : -1;
}

/* ------------------------------------------------------------------ dylib 公钥补丁 */

enum { DY_MISSING = 0, DY_UNTOUCHED = 1, DY_PATCHED = 2, DY_UNKNOWN = 3 };

static int count_occ(const uint8_t *hay, size_t hn, const char *needle, size_t nn, off_t *offs, int maxoff)
{
    int c = 0;
    if (nn == 0 || hn < nn) return 0;
    for (size_t i = 0; i + nn <= hn; i++) {
        if (hay[i] == (uint8_t)needle[0] && memcmp(hay + i, needle, nn) == 0) {
            if (offs && c < maxoff) offs[c] = (off_t)i;
            c++;
            i += nn - 1;
        }
    }
    return c;
}

static int dylib_state_detail(int *nv, int *nm)
{
    if (nv) *nv = 0;
    if (nm) *nm = 0;
    size_t n = 0;
    uint8_t *d = read_whole_file(kDylibPath, &n);
    if (!d) return DY_MISSING;
    int v = count_occ(d, n, kVendorB64, kVendorB64Len, NULL, 0);
    int m = count_occ(d, n, kMapperB64, kMapperB64Len, NULL, 0);
    free(d);
    if (nv) *nv = v;
    if (nm) *nm = m;
    if (v > 0 && m == 0) return DY_UNTOUCHED;
    if (m > 0 && v == 0) return DY_PATCHED;
    return DY_UNKNOWN;
}

static int dylib_state(void) { return dylib_state_detail(NULL, NULL); }

static int restore_dylib(void);

static int patch_dylib(int *count_out)
{
    if (count_out) *count_out = 0;
    size_t n = 0;
    uint8_t *d = read_whole_file(kDylibPath, &n);
    if (!d) { jlog("patch: cannot read %s: %s", kDylibPath, strerror(errno)); return -1; }

    int nv = count_occ(d, n, kVendorB64, kVendorB64Len, NULL, 0);
    int nm = count_occ(d, n, kMapperB64, kMapperB64Len, NULL, 0);
    if (nv == 0) {
        free(d);
        if (nm > 0) { jlog("patch: dylib 已是本工具公钥（%d 处），无需处理", nm); return 0; }
        jlog("patch: dylib 中既无厂家公钥也无工具公钥，版本不匹配（期望 2.16.54）");
        return -2;
    }

    /* 备份（已存在则保留最早那份） */
    struct stat bst;
    if (stat(kBackupPath, &bst) != 0) {
        if (write_file_atomic(kBackupPath, d, n, 0644, 0, 0) != 0) {
            jlog("patch: 备份到 %s 失败: %s", kBackupPath, strerror(errno));
            free(d);
            return -3;
        }
        jlog("patch: 已备份原始 dylib -> %s (%zu 字节)", kBackupPath, n);
    }

    off_t offs[8];
    int cnt = count_occ(d, n, kVendorB64, kVendorB64Len, offs, 8);
    if (cnt > 8) cnt = 8;
    for (int i = 0; i < cnt; i++) {
        memcpy(d + offs[i], kMapperB64, kMapperB64Len);
    }

    /* 关键：改字节后必须重算代码签名页哈希，否则 amfid 拒绝加载、SpringBoard 崩溃循环 */
    int cds = 0, pages = 0;
    int hrc = macho_rehash(d, n, 1, &cds, &pages);
    if (hrc != 0) {
        jlog("patch: 重算代码签名哈希失败 (rc=%d)，放弃写入并保持原文件", hrc);
        free(d);
        return -6;
    }

    struct stat st;
    mode_t mode = 0644;
    uid_t uid = 0;
    gid_t gid = 0;
    if (stat(kDylibPath, &st) == 0) {
        mode = st.st_mode & 07777;
        uid = st.st_uid;
        gid = st.st_gid;
    }
    int rc = write_file_atomic(kDylibPath, d, n, mode, uid, gid);
    free(d);
    if (rc != 0) { jlog("patch: 写回 dylib 失败: %s", strerror(errno)); return -4; }

    int st2 = dylib_state();
    if (st2 != DY_PATCHED) { jlog("patch: 写入后校验失败 (state=%d)", st2); return -5; }
    if (verify_dylib_signature() != 0) {
        jlog("patch: 重签名后哈希校验仍不一致，立即从备份还原原版 dylib");
        restore_dylib();
        return -7;
    }
    if (count_out) *count_out = cnt;
    jlog("patch: 原地替换厂家公钥 %d 处，文件长度不变 (%zu 字节)", cnt, n);
    jlog("patch: 已重算代码签名 (%d 个 CodeDirectory / %d 页)，amfid 可正常校验", cds, pages);
    return cnt > 0 ? cnt : 0;
}

/* 兼容旧版本遗留：dylib 已替换成工具公钥但签名哈希失效（旧版没重签名）时，原地修复哈希 */
static int resign_patched_dylib(void)
{
    if (dylib_state() != DY_PATCHED) return -1;
    size_t n = 0;
    uint8_t *d = read_whole_file(kDylibPath, &n);
    if (!d) return -2;
    int cds = 0, pages = 0;
    int rc = macho_rehash(d, n, 1, &cds, &pages);
    if (rc != 0) { jlog("resign: 重算代码签名哈希失败 (rc=%d)", rc); free(d); return -3; }
    struct stat st;
    mode_t mode = 0644; uid_t uid = 0; gid_t gid = 0;
    if (stat(kDylibPath, &st) == 0) { mode = st.st_mode & 07777; uid = st.st_uid; gid = st.st_gid; }
    rc = write_file_atomic(kDylibPath, d, n, mode, uid, gid);
    free(d);
    if (rc != 0) { jlog("resign: 写回失败: %s", strerror(errno)); return -4; }
    if (verify_dylib_signature() != 0) { jlog("resign: 写入后哈希校验失败"); return -5; }
    jlog("resign: 已重算代码签名 (%d 个 CodeDirectory / %d 页)", cds, pages);
    return 0;
}

static int restore_dylib(void)
{
    size_t n = 0;
    uint8_t *b = read_whole_file(kBackupPath, &n);
    if (!b) { jlog("restore: 没有备份文件 %s", kBackupPath); return -1; }
    struct stat st;
    mode_t mode = 0644; uid_t uid = 0; gid_t gid = 0;
    if (stat(kDylibPath, &st) == 0) { mode = st.st_mode & 07777; uid = st.st_uid; gid = st.st_gid; }
    int rc = write_file_atomic(kDylibPath, b, n, mode, uid, gid);
    free(b);
    if (rc != 0) { jlog("restore: 写回 dylib 失败: %s", strerror(errno)); return -2; }
    int s = dylib_state();
    if (s != DY_UNTOUCHED) { jlog("restore: 还原后状态异常 (state=%d)", s); return -3; }
    jlog("restore: 已从备份还原 SpringBoardService.dylib");
    return 0;
}

/* ------------------------------------------------------------------ ldys3Settings 偏好写入 */

static CFMutableDictionaryRef prefs_load(void)
{
    int fd = open(kPrefsPath, O_RDONLY);
    if (fd < 0) return NULL;
    close(fd);
    size_t n = 0;
    uint8_t *b = read_whole_file(kPrefsPath, &n);
    if (!b) return NULL;
    CFDataRef d = CFDataCreate(kCFAllocatorDefault, b, (CFIndex)n);
    free(b);
    if (!d) return NULL;
    CFPropertyListRef pl = CFPropertyListCreateWithData(kCFAllocatorDefault, d,
                                                        kCFPropertyListImmutable, NULL, NULL);
    CFRelease(d);
    if (!pl) return NULL;
    if (CFGetTypeID(pl) != CFDictionaryGetTypeID()) { CFRelease(pl); return NULL; }
    CFMutableDictionaryRef md = (CFMutableDictionaryRef)CFPropertyListCreateDeepCopy(
        kCFAllocatorDefault, pl, kCFPropertyListMutableContainers);
    CFRelease(pl);
    return md;
}

static char *prefs_get_api_host(void)
{
    CFMutableDictionaryRef d = prefs_load();
    if (!d) return NULL;
    CFStringRef v = (CFStringRef)CFDictionaryGetValue(d, CFSTR(kPrefsDomainKey));
    char *out = NULL;
    if (v && CFGetTypeID(v) == CFStringGetTypeID()) {
        char buf[512] = {0};
        if (CFStringGetCString(v, buf, sizeof(buf), kCFStringEncodingUTF8)) {
            out = strdup(buf);
        }
    }
    CFRelease(d);
    return out;
}

static int prefs_write_api_host(const char *value)
{
    CFMutableDictionaryRef d = prefs_load();
    if (!d) {
        d = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                      &kCFTypeDictionaryKeyCallBacks,
                                      &kCFTypeDictionaryValueCallBacks);
    }
    if (!d) return -1;
    CFStringRef cv = CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);
    CFDictionarySetValue(d, CFSTR(kPrefsDomainKey), cv);
    CFRelease(cv);

    CFDataRef out = CFPropertyListCreateData(kCFAllocatorDefault, d,
                                             kCFPropertyListXMLFormat_v1_0, 0, NULL);
    CFRelease(d);
    if (!out) { jlog("prefs: 序列化 ldys3Settings 失败"); return -2; }

    ensure_parent_dir(kPrefsPath);
    int rc = write_file_atomic(kPrefsPath, CFDataGetBytePtr(out),
                               (size_t)CFDataGetLength(out), 0644, 501, 501);
    CFRelease(out);
    if (rc != 0) { jlog("prefs: 写入 %s 失败: %s", kPrefsPath, strerror(errno)); return -3; }
    chown(kPrefsPath, 501, 501);
    chmod(kPrefsPath, 0644);

    killall_proc("cfprefsd");

    char *verify = prefs_get_api_host();
    int ok = (verify && strcmp(verify, value) == 0);
    if (!ok) jlog("prefs: 写入后校验失败，当前值: %s", verify ? verify : "<空>");
    else jlog("prefs: ldys3_apiHost = %s（cfprefsd 已刷新）", value);
    free(verify);
    return ok ? 0 : -4;
}

static int prefs_remove_api_host(void)
{
    CFMutableDictionaryRef d = prefs_load();
    if (!d) { jlog("prefs: %s 不存在或无法解析，无需还原", kPrefsPath); return 0; }
    CFDictionaryRemoveValue(d, CFSTR(kPrefsDomainKey));
    CFDataRef out = CFPropertyListCreateData(kCFAllocatorDefault, d,
                                             kCFPropertyListXMLFormat_v1_0, 0, NULL);
    CFRelease(d);
    if (!out) return -1;
    int rc = write_file_atomic(kPrefsPath, CFDataGetBytePtr(out),
                               (size_t)CFDataGetLength(out), 0644, 501, 501);
    CFRelease(out);
    if (rc == 0) {
        chown(kPrefsPath, 501, 501);
        chmod(kPrefsPath, 0644);
        killall_proc("cfprefsd");
        jlog("prefs: 已移除 %s，apiHost 恢复默认 https://wkwk.xor.moe", kPrefsDomainKey);
    } else {
        jlog("prefs: 写回失败: %s", strerror(errno));
    }
    return rc;
}

/* ------------------------------------------------------------------ 分布式通知 */

typedef CFNotificationCenterRef (*dc_fn_t)(void);

static CFNotificationCenterRef g_dc = NULL;
static int g_dc_tried = 0;

static CFNotificationCenterRef dc_center(void)
{
    if (!g_dc_tried) {
        g_dc_tried = 1;
        void *h = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
        if (!h) h = dlopen(NULL, RTLD_LAZY);
        if (h) {
            void *sym = dlsym(h, "CFNotificationCenterGetDistributedCenter");
            if (sym) {
                dc_fn_t fn = (dc_fn_t)sym;
                g_dc = fn();
            }
        }
    }
    return g_dc;
}

static long long extract_ll(const char *json, const char *key)
{
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p == '"') p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return -1;
    return v;
}

static void handle_reply(const char *json)
{
    long long ex = extract_ll(json, "expireTime");
    if (ex >= 0) {
        long long prev = g_expire;
        g_expire = ex;
        if (ex != prev) {
            jlog("expireTime=%lld -> %s", ex,
                 ex > kVipThreshold ? "VIP 已生效" : "未到阈值");
        }
    }
    if (strstr(json, "userInfoChanged")) {
        jlog("收到 userInfoChanged: %s", json);
    } else if (strstr(json, "pongSpringboard") || strstr(json, "pongDaemon") ||
               strstr(json, "pongBackboardd")) {
        jlog("收到回包: %s", json);
    }
}

static void notif_callback(CFNotificationCenterRef center, void *observer,
                           CFNotificationName name, const void *object,
                           CFDictionaryRef info)
{
    (void)center; (void)observer; (void)name; (void)info;
    if (!object) return;
    if (CFGetTypeID(object) != CFStringGetTypeID()) return;
    char buf[2048];
    if (!CFStringGetCString((CFStringRef)object, buf, sizeof(buf), kCFStringEncodingUTF8)) return;
    handle_reply(buf);
}

static int post_json(const char *name, const char *json)
{
    CFNotificationCenterRef c = dc_center();
    if (!c) return -1;
    CFStringRef n = CFStringCreateWithCString(kCFAllocatorDefault, name, kCFStringEncodingUTF8);
    CFStringRef o = CFStringCreateWithCString(kCFAllocatorDefault, json, kCFStringEncodingUTF8);
    if (!n || !o) {
        if (n) CFRelease(n);
        if (o) CFRelease(o);
        return -1;
    }
    CFNotificationCenterPostNotification(c, n, (const void *)o, NULL, true);
    CFRelease(o);
    CFRelease(n);
    return 0;
}

static void do_ping(const char *tag, int verbose)
{
    char msg[256];
    snprintf(msg, sizeof(msg), "{\"task\":\"ping\",\"replyServerName\":\"%s\"}", kReplyChannel);
    int r = post_json(kSpringBoardServer, msg);
    if (verbose) {
        jlog("ping(%s) -> %s %s", tag, kSpringBoardServer, r == 0 ? "已发送" : "发送失败");
    } else if (r != 0) {
        jlog("ping(%s) 失败", tag);
    }
}

static void register_observer(void)
{
    CFNotificationCenterRef c = dc_center();
    if (!c) { jlog("无法获取分布式通知中心（CFNotificationCenterGetDistributedCenter）"); return; }
    CFNotificationCenterAddObserver(c, NULL, notif_callback,
                                    CFSTR(kReplyChannel), NULL,
                                    CFNotificationSuspensionBehaviorDeliverImmediately);
    CFNotificationCenterAddObserver(c, NULL, notif_callback,
                                    CFSTR(kSpringBoardMsg), NULL,
                                    CFNotificationSuspensionBehaviorDeliverImmediately);
    jlog("已注册分布式通知观察: %s / %s", kReplyChannel, kSpringBoardMsg);
}

/* ------------------------------------------------------------------ JWT 签发 */

static SecKeyRef g_key = NULL;
static pthread_mutex_t g_key_mu = PTHREAD_MUTEX_INITIALIZER;

static SecKeyRef jwt_key(void)
{
    pthread_mutex_lock(&g_key_mu);
    if (g_key) { pthread_mutex_unlock(&g_key_mu); return g_key; }

    uint8_t der[4096];
    size_t derlen = 0;
    if (b64_dec(kPrivKeyB64, der, sizeof(der), &derlen) != 0 || derlen == 0) {
        jlog("JWT: 私钥 base64 解码失败");
        pthread_mutex_unlock(&g_key_mu);
        return NULL;
    }
    CFDataRef cfder = CFDataCreate(kCFAllocatorDefault, der, (CFIndex)derlen);
    CFMutableDictionaryRef attrs =
        CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                  &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(attrs, kSecAttrKeyType, kSecAttrKeyTypeRSA);
    CFDictionarySetValue(attrs, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
    int bits = 2096;
    CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &bits);
    CFDictionarySetValue(attrs, kSecAttrKeySizeInBits, num);
    CFRelease(num);

    CFErrorRef err = NULL;
    SecKeyRef key = SecKeyCreateWithData(cfder, attrs, &err);
    if (!key) {
        /* 某些系统版本不接受自定义位数提示，去掉 size 再试 */
        if (err) { CFRelease(err); err = NULL; }
        CFDictionaryRemoveValue(attrs, kSecAttrKeySizeInBits);
        key = SecKeyCreateWithData(cfder, attrs, &err);
    }
    CFRelease(attrs);
    CFRelease(cfder);
    if (!key) {
        if (err) {
            CFStringRef d2 = CFErrorCopyDescription(err);
            char b[256] = "?";
            if (d2) {
                CFStringGetCString(d2, b, sizeof(b), kCFStringEncodingUTF8);
                CFRelease(d2);
            }
            jlog("JWT: SecKeyCreateWithData 失败: %s", b);
            CFRelease(err);
        } else {
            jlog("JWT: SecKeyCreateWithData 失败");
        }
        pthread_mutex_unlock(&g_key_mu);
        return NULL;
    }
    g_key = key;
    pthread_mutex_unlock(&g_key_mu);
    return g_key;
}

static int jwt_make(const char *payload_json, char *out, size_t outsz)
{
    SecKeyRef key = jwt_key();
    if (!key) return -1;

    static const char *hdr = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
    char hb[128], pb[1024];
    b64url_enc((const uint8_t *)hdr, strlen(hdr), hb);
    b64url_enc((const uint8_t *)payload_json, strlen(payload_json), pb);

    char input[1280];
    int n = snprintf(input, sizeof(input), "%s.%s", hb, pb);
    if (n <= 0 || (size_t)n >= sizeof(input)) return -1;

    CFDataRef msg = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)input, (CFIndex)n);
    CFErrorRef err = NULL;
    CFDataRef sig = SecKeyCreateSignature(key,
                                          kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
                                          msg, &err);
    CFRelease(msg);
    if (!sig) {
        if (err) {
            CFStringRef d2 = CFErrorCopyDescription(err);
            char b[256] = "?";
            if (d2) {
                CFStringGetCString(d2, b, sizeof(b), kCFStringEncodingUTF8);
                CFRelease(d2);
            }
            jlog("JWT: 签名失败: %s", b);
            CFRelease(err);
        } else {
            jlog("JWT: 签名失败");
        }
        return -2;
    }
    char sb[1024];
    b64url_enc(CFDataGetBytePtr(sig), (size_t)CFDataGetLength(sig), sb);
    CFRelease(sig);

    int m = snprintf(out, outsz, "%s.%s", input, sb);
    if (m <= 0 || (size_t)m >= outsz) return -3;
    return 0;
}

/* ------------------------------------------------------------------ HTTP 路由 */

static void make_session(char *out, size_t sz)
{
    uint32_t a = arc4random(), b = arc4random(), c = arc4random(), d = arc4random();
    snprintf(out, sz, "jyvip-%08x%08x%08x%08x", a, b, c, d);
}

static void build_body(const char *target, char *body, size_t bsz)
{
    char path[kPathLen];
    snprintf(path, sizeof(path), "%s", target);
    char *q = strchr(path, '?');
    if (q) *q = 0;

    if (strstr(path, "login_or_register") || strstr(path, "login_with_session_token")) {
        __sync_fetch_and_add(&g_login_served, 1);
    }
    jlog("REQ %s", target);

    size_t plen = strlen(path);
    /* 1) ldysdaemon 后门轮询：绝不下发命令 */
    if (!strcmp(path, "/f") || (plen >= 2 && !strcmp(path + plen - 2, "/f"))) {
        snprintf(body, bsz, "{\"has\":false}");
        return;
    }

    char session[64];
    make_session(session, sizeof(session));
    char payload[768];
    int is_login = 0;

    if (strstr(path, "/v2/login_or_register")) {
        is_login = 1;
    } else if (strstr(path, "/v3/user/login_or_register_with_id") ||
               strstr(path, "/v3/user/login_with_session_token") ||
               strstr(path, "/v3/user/deposit")) {
        is_login = 1;
    }

    if (is_login) {
        snprintf(payload, sizeof(payload),
                 "{\"success\":true,\"username\":\"%s\",\"type\":\"%s\","
                 "\"sessionToken\":\"%s\",\"expire_time\":\"%s\",\"expireTime\":%lld}",
                 kUserName, kVipType, session, kExpireString, kExpireUnix);
    } else if (strstr(path, "/v2/ce")) {
        snprintf(payload, sizeof(payload),
                 "{\"success\":true,\"e\":\"%s\",\"expire_time\":\"%s\",\"expireTime\":%lld}",
                 kExpireString, kExpireString, kExpireUnix);
    } else if (strstr(path, "/v3/app/update_info")) {
        snprintf(body, bsz,
                 "{\"success\":true,\"has_update\":false,\"update_content\":\"\","
                 "\"force_update\":false,\"version_code\":\"2.16.54\"}");
        return;
    } else if (strstr(path, "/v2/bundle/app/message")) {
        snprintf(body, bsz,
                 "{\"success\":true,\"has_message\":false,\"message\":\"\","
                 "\"has_update\":false,\"update_content\":\"\",\"force_update\":false}");
        return;
    } else if (strstr(path, "/v2/keymap") || strstr(path, "/v2/share") ||
               strstr(path, "/v3/")) {
        snprintf(body, bsz, "{\"success\":true,\"reason\":\"\"}");
        return;
    } else {
        snprintf(body, bsz, "{\"success\":true,\"ok\":1}");
        return;
    }

    char token[1792];
    if (jwt_make(payload, token, sizeof(token)) != 0) {
        snprintf(body, bsz, "{\"success\":false,\"reason\":\"sign failed\"}");
        return;
    }
    snprintf(body, bsz, "{\"success\":true,\"t\":\"%s\"}", token);
}

/* ------------------------------------------------------------------ HTTP 连接处理 */

static long header_content_length(const char *head, const char *head_end)
{
    const char *p = head;
    while (p < head_end) {
        if (strncasecmp(p, "content-length:", 15) == 0) {
            return strtol(p + 15, NULL, 10);
        }
        const char *nl = strstr(p, "\r\n");
        if (!nl || nl >= head_end) break;
        p = nl + 2;
    }
    return 0;
}

static void send_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t w = send(fd, buf, len, 0);
        if (w <= 0) break;
        buf += w;
        len -= (size_t)w;
    }
}

static void *conn_thread(void *arg)
{
    int fd = (int)(intptr_t)arg;
    char buf[kReqLen];
    size_t len = 0;
    int hdr_end = -1;
    long clen = 0;

    while (len < sizeof(buf) - 1) {
        ssize_t r = recv(fd, buf + len, sizeof(buf) - 1 - len, 0);
        if (r <= 0) break;
        len += (size_t)r;
        buf[len] = 0;
        if (hdr_end < 0) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                hdr_end = (int)(p - buf) + 4;
                clen = header_content_length(buf, p);
            }
        }
        if (hdr_end >= 0 && (long)len >= (long)hdr_end + clen) break;
    }

    if (hdr_end > 0) {
        char target[kPathLen] = {0};
        char method[16] = {0};
        if (sscanf(buf, "%15s %511s", method, target) == 2) {
            char body[kBodyLen];
            build_body(target, body, sizeof(body));
            size_t blen = strlen(body);
            char resp[kBodyLen + 512];
            int hn = snprintf(resp, sizeof(resp),
                              "HTTP/1.1 200 OK\r\n"
                              "Content-Type: application/json; charset=utf-8\r\n"
                              "Content-Length: %zu\r\n"
                              "Connection: close\r\n"
                              "Server: nginx\r\n\r\n",
                              blen);
            memcpy(resp + hn, body, blen);
            send_all(fd, resp, (size_t)hn + blen);
        }
    }
    close(fd);
    return NULL;
}

static void *accept_thread(void *arg)
{
    int lfd = (int)(intptr_t)arg;
    for (;;) {
        struct sockaddr_in ca;
        socklen_t cl = sizeof(ca);
        int cfd = accept(lfd, (struct sockaddr *)&ca, &cl);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            /* 监听 fd 被关闭或出错，退出循环 */
            break;
        }
        struct timeval tv;
        tv.tv_sec = 3;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, conn_thread, (void *)(intptr_t)cfd) != 0) {
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    g_server_running = 0;
    return NULL;
}

static int start_server(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { jlog("socket: %s", strerror(errno)); return -1; }
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(kMockPort);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        jlog("bind 127.0.0.1:%d 失败: %s", kMockPort, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 32) != 0) {
        jlog("listen 失败: %s", strerror(errno));
        close(fd);
        return -1;
    }
    g_server_fd = fd;
    g_server_running = 1;
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, accept_thread, (void *)(intptr_t)fd) != 0) {
        jlog("pthread_create(accept) 失败");
        close(fd);
        g_server_running = 0;
        pthread_attr_destroy(&attr);
        return -1;
    }
    pthread_attr_destroy(&attr);
    jlog("HTTP 服务已监听 http://127.0.0.1:%d", kMockPort);
    return fd;
}

/* ------------------------------------------------------------------ 守护模式 */

static int g_tick = 0;
static int g_sb_checking = 0;           /* 注销后监控 SpringBoard 是否恢复 */
static int g_sb_check_ticks = 0;
static pid_t g_sb_pid = 0;

/* 注销后每 5s 采样一次 SpringBoard PID：
 *   - 连续两次采到同一个 PID = 已恢复（说明重签名后的 dylib 被 amfid 接受）；
 *   - PID 不断变化或 25s 内始终起不来 = 崩溃循环，立即还原原版 dylib 并再次注销，避免设备卡死在注销界面。 */
static void respring_check_tick(void)
{
    if (!g_sb_checking) return;
    g_sb_check_ticks++;
    pid_t p = springboard_pid();
    if (p > 0) {
        if (g_sb_pid == p) {
            jlog("SpringBoard 已恢复稳定运行 (pid=%d)", (int)p);
            g_sb_checking = 0;
            return;
        }
        if (g_sb_pid != 0) {
            jlog("SpringBoard 重启后 PID 变化 (%d -> %d)，疑似崩溃循环", (int)g_sb_pid, (int)p);
        }
        g_sb_pid = p;
        if (g_sb_check_ticks == 1) return;         /* 下个 tick 再确认是不是同一个 PID */
    }
    if (g_sb_check_ticks >= 5) {
        jlog("SpringBoard 在 25s 内未稳定运行，判定补丁后崩溃循环；自动还原原版 dylib 并注销恢复");
        g_sb_checking = 0;
        if (restore_dylib() == 0) {
            jlog("已还原原版 SpringBoardService.dylib（原始签名完整），现在注销 SpringBoard 恢复系统");
        } else {
            jlog("还原原版 dylib 失败，请手动用备份替换后重启");
        }
        killall_proc("SpringBoard");
    }
}

static void timer_cb(CFRunLoopTimerRef timer, void *info)
{
    (void)timer; (void)info;
    g_tick++;

    if (!g_server_running) {
        jlog("HTTP 服务未运行，尝试重新监听");
        start_server();
    }

    if (g_need_respring) {
        g_need_respring = 0;
        jlog("注销 SpringBoard 以加载已重算代码签名的 dylib");
        killall_proc("SpringBoard");
        g_sb_checking = 1;
        g_sb_check_ticks = 0;
        g_sb_pid = 0;
        return;                         /* 下一拍开始监控 PID 并 ping */
    }

    if (g_sb_checking) {
        respring_check_tick();
        return;                         /* 监控期间不 ping，等 SpringBoard 稳定 */
    }

    int verbose = (g_tick <= 3) || (g_tick % 12 == 0);
    do_ping("timer", verbose);
}

static int daemon_main(void)
{
    signal(SIGPIPE, SIG_IGN);
    jlog("===== jyvipmapper daemon start (uid=%d, pid=%d) =====", (int)getuid(), (int)getpid());

    struct stat st;
    if (stat(JB_ROOT, &st) != 0) {
        jlog("未检测到 /var/jb，本工具仅支持 Dopamine rootless");
        return 1;
    }

    int stt = dylib_state();
    if (stt == DY_UNTOUCHED) {
        int cnt = 0;
        int rc = patch_dylib(&cnt);
        if (rc > 0) {
            g_need_respring = 1;
        } else if (rc == 0) {
            jlog("公钥已是本工具公钥（可能被并发处理），跳过");
        } else {
            jlog("公钥补丁失败 (rc=%d)，保持原版 dylib 不注销", rc);
        }
    } else if (stt == DY_PATCHED) {
        if (verify_dylib_signature() == 0) {
            jlog("dylib 已是本工具公钥且代码签名哈希有效，跳过补丁");
        } else {
            jlog("检测到 dylib 已是工具公钥但代码签名哈希失效（旧版遗留），原地重算签名");
            if (resign_patched_dylib() == 0) {
                g_need_respring = 1;
            } else {
                jlog("重算签名失败，从备份还原原版 dylib");
                if (restore_dylib() == 0) g_need_respring = 1;
            }
        }
    } else if (stt == DY_MISSING) {
        jlog("未找到 %s（请确认「佳影游戏厅2」2.16.54 已安装）", kDylibPath);
    } else {
        jlog("dylib 状态未识别（可能版本不匹配，期望 2.16.54）");
    }

    prefs_write_api_host(kApiHostValue);

    start_server();

    register_observer();

    CFRunLoopTimerRef t = CFRunLoopTimerCreate(kCFAllocatorDefault,
                                               CFAbsoluteTimeGetCurrent() + 2.0,
                                               5.0, 0, 0, timer_cb, NULL);
    CFRunLoopAddTimer(CFRunLoopGetCurrent(), t, kCFRunLoopDefaultMode);
    jlog("进入主循环（每 5s ping 一次，首次必要时注销 SpringBoard）");
    CFRunLoopRun();
    return 0;
}

/* ------------------------------------------------------------------ 一次性命令 */

static void print_state(void)
{
    int nv = 0, nm = 0;
    int s = dylib_state_detail(&nv, &nm);
    const char *sn = s == DY_MISSING ? "未找到 dylib"
                   : s == DY_UNTOUCHED ? "未打补丁（厂家公钥）"
                   : s == DY_PATCHED ? "已打补丁（工具公钥）"
                   : "未识别（可能版本不匹配）";
    printf("uid=%d euid=%d\n", (int)getuid(), (int)geteuid());
    printf("jailbreak: %s\n", access(JB_ROOT, F_OK) == 0 ? "rootless (/var/jb) 存在" : "/var/jb 不存在");
    printf("dylib: %s (vendor=%d, mapper=%d)\n", sn, nv, nm);
    if (s == DY_PATCHED || s == DY_UNTOUCHED) {
        printf("signature: %s\n", verify_dylib_signature() == 0 ? "有效（页哈希与内容一致）" : "无效（amfid 会拒绝加载）");
    }
    printf("backup: %s\n", access(kBackupPath, F_OK) == 0 ? "存在" : "无");

    char *host = prefs_get_api_host();
    printf("ldys3_apiHost: %s\n", host ? host : "<未设置/无配置文件>");
    free(host);

    /* 检查端口是否有人监听 */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int up = 0;
    if (fd >= 0) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(kMockPort);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        struct timeval tv = { 1, 0 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct timeval tv2 = { 1, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof(tv2));
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) up = 1;
        close(fd);
    }
    printf("mock server: %s\n", up ? "运行中 (127.0.0.1:1203)" : "未运行");
}

static int cmd_ping(void)
{
    register_observer();
    do_ping("cli", 1);
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1.5, false);
    return 0;
}

static int cmd_unlock(void)
{
    int stt = dylib_state();
    int patched_now = 0;
    if (stt == DY_UNTOUCHED) {
        int cnt = 0;
        int rc = patch_dylib(&cnt);
        if (rc > 0) patched_now = 1;
    } else if (stt == DY_PATCHED) {
        if (verify_dylib_signature() != 0) {
            jlog("dylib 已是工具公钥但签名哈希失效，原地重算");
            if (resign_patched_dylib() == 0) {
                patched_now = 1;
            } else {
                jlog("重算签名失败，还原原版 dylib");
                restore_dylib();
                return 1;
            }
        } else {
            jlog("dylib 已是工具公钥且签名有效");
        }
    } else if (stt == DY_MISSING) {
        jlog("未找到 dylib，请先安装「佳影游戏厅2」2.16.54");
        return 1;
    } else {
        jlog("dylib 状态未识别（可能版本不匹配）");
        return 1;
    }

    prefs_write_api_host(kApiHostValue);
    register_observer();

    if (patched_now) {
        jlog("注销 SpringBoard 以加载新公钥");
        killall_proc("SpringBoard");
        sleep(6);
    }
    for (int i = 0; i < 3; i++) {
        do_ping("unlock", 1);
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 1.5, false);
    }
    if (g_expire > kVipThreshold) {
        jlog("解锁成功：expireTime=%lld", g_expire);
        return 0;
    }
    jlog("未在 1.5s 内收到回包；若刚打完补丁，请稍后重试本命令，或确认常驻服务已启动");
    return 0;
}

static int cmd_restore(void)
{
    restore_dylib();
    prefs_remove_api_host();
    jlog("还原完成，执行 killall -9 SpringBoard（或重启设备）后原版 dylib 生效");
    return 0;
}

static int cmd_respring(void)
{
    jlog("killall -9 SpringBoard");
    killall_proc("SpringBoard");
    return 0;
}

static void usage(void)
{
    printf("jyvipmapper — 佳影游戏厅2 2.16.54 rootless 解锁工具\n\n"
           "用法:\n"
           "  jyvipmapper daemon      守护进程（LaunchDaemon 自动拉起，通常无需手动执行）\n"
           "  jyvipmapper status      查看补丁 / 配置 / 服务状态\n"
           "  jyvipmapper unlock      手动执行一次：补丁 + 写配置 + ping 触发自动登录\n"
           "  jyvipmapper patch       只打公钥补丁\n"
           "  jyvipmapper restore     还原 dylib 与配置\n"
           "  jyvipmapper ping        向 SpringBoardService 发一次 ping\n"
           "  jyvipmapper respring    注销 SpringBoard\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *cmd = argc > 1 ? argv[1] : "";

    if (!strcmp(cmd, "daemon"))   return daemon_main();
    if (!strcmp(cmd, "status"))   { print_state(); return 0; }
    if (!strcmp(cmd, "unlock"))   return cmd_unlock();
    if (!strcmp(cmd, "patch")) {
        int s = dylib_state();
        if (s == DY_PATCHED) { jlog("已经是工具公钥"); return 0; }
        int cnt = 0;
        int rc = patch_dylib(&cnt);
        return rc >= 0 ? 0 : 1;
    }
    if (!strcmp(cmd, "restore"))  return cmd_restore();
    if (!strcmp(cmd, "ping"))     return cmd_ping();
    if (!strcmp(cmd, "respring")) return cmd_respring();

    usage();
    return 1;
}
