
/*
 * 运行见证探针（合成工位专用，Linux x86-64）。
 *
 * 与经典 probe.c 的区别：每个调用的输出结构放在独立 mmap 页的页首，
 * 调用前把该页保护为 PROT_READ。构件对输出区的每一次存储都会触发
 * SIGSEGV(SEGV_ACCERR)：处理器记录故障偏移、故障指令 RIP，临时把页
 * 改回可写并置 EFLAGS.TF 单步执行该存储；SIGTRAP 处理器在该存储完成
 * 后快照 12 字节输出、重新把页保护为只读。于是“写入后又还原”的瞬时
 * 写入也会留下有序见证，且每条事件都带可回查的指令地址与写后快照。
 *
 * 本可执行文件导出自己的 mprotect 拦截器（构建带 -rdynamic），
 * dlopen 构件内对 mprotect 的调用会被记录调用者返回地址；结合调用后
 * /proc/self/maps 的页权限，可以识别守卫被构件自行解除的观察盲区。
 *
 * 输入（stdin，每行一次调用，Tab 分隔）：
 *   <构件绝对路径>\t<调用标识>\t<版本>\t<count>\t<spread>\t<gain>
 * 同一进程内顺序执行多行；每个调用使用全新见证状态与独立页，
 * 事件序号按调用从 1 重新开始，拒绝调用的痕迹不会带入后续正常读数。
 *
 * 输出协议（stdout，Tab 分隔，行尾 LF）：
 *   wopen\t1\t4096
 *   wcall\t<idx>\t<callId>\t<version>\t<bindOffHex>\t<owner>\t<status>\t
 *          <reading>\t<flags>\t<scale>\t<initialHex24>\t<finalHex24>\t
 *          <mapPerms4>\t<events>\t<truncated>\t<protects>
 *   wevent\t<idx>\t<seq>\t<off>\t<ripAbs16>\t<ripOffHex|->\t<owner|->\t
 *          <instrHex32>\t<afterHex24>
 *   mevent\t<idx>\t<seq>\t<addrOffHex>\t<len>\t<prot>\t
 *          <callerAbs16>\t<callerOffHex|->\t<owner|->\t<callerInstrHex32>
 *   wclose\t<calls>
 * 致命错误输出 werror\t<category> 并非零退出。
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define WITNESS_PROTOCOL "1"
#define PAGE_BYTES 4096
#define OUT_BYTES 12
#define MAX_CALLS 8
#define MAX_EVENTS 64
#define MAX_PROTECTS 16
#define MAX_HANDLES 8
#define INSTR_BYTES 16

struct sample_out {
    int32_t reading;
    int32_t flags;
    int32_t scale;
};
typedef int (*meter_fn)(int32_t, int32_t, int32_t, struct sample_out *);

struct wevent {
    int seq;
    int off;
    uintptr_t rip;
    unsigned char instr[INSTR_BYTES];
    unsigned char after[OUT_BYTES];
    int after_valid;
    char owner[PATH_MAX];
    uintptr_t owner_off;
    int owner_ok;
};

struct mevent {
    int seq;
    uintptr_t addr_off;
    size_t len;
    int prot;
    uintptr_t caller;
    unsigned char caller_instr[INSTR_BYTES];
    char owner[PATH_MAX];
    uintptr_t owner_off;
    int owner_ok;
};

struct watch_state {
    int armed;
    int index;
    unsigned char *page;
    int ev_count;
    int ev_truncated;
    int current_event;
    struct wevent events[MAX_EVENTS];
    int me_count;
    struct mevent protects[MAX_PROTECTS];
};

static struct watch_state W;

struct handle_entry {
    char path[PATH_MAX];
    void *handle;
};
static struct handle_entry handles[MAX_HANDLES];
static int handle_count = 0;

/* ---- mprotect 拦截：只记录触及当前见证页的调用，再转发给 libc ---- */
int mprotect(void *addr, size_t len, int prot) {
    static int (*real_mprotect)(void *, size_t, int) = NULL;
    if (real_mprotect == NULL) {
        real_mprotect = (int (*)(void *, size_t, int))dlsym(RTLD_NEXT, "mprotect");
    }
    if (W.armed && W.page != NULL) {
        uintptr_t target = (uintptr_t)addr;
        uintptr_t base = (uintptr_t)W.page;
        if (target < base + PAGE_BYTES && target + len > base) {
            if (W.me_count < MAX_PROTECTS) {
                struct mevent *m = &W.protects[W.me_count];
                m->seq = W.me_count + 1;
                m->addr_off = target - base;
                m->len = len;
                m->prot = prot;
                m->caller = (uintptr_t)__builtin_return_address(0);
                W.me_count++;
            }
        }
    }
    if (real_mprotect != NULL) return real_mprotect(addr, len, prot);
    errno = ENOSYS;
    return -1;
}

/* ---- 守卫页写陷阱与单步 ---- */
static void guard_segv(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)ctx;
    uintptr_t addr = (uintptr_t)si->si_addr;
    if (si->si_code != SEGV_ACCERR || W.page == NULL
        || addr < (uintptr_t)W.page || addr >= (uintptr_t)W.page + PAGE_BYTES) {
        signal(SIGSEGV, SIG_DFL);
        return; /* 非本见证页故障：恢复默认处置后重试 */
    }
    if (W.ev_count < MAX_EVENTS) {
        struct wevent *e = &W.events[W.ev_count];
        e->seq = W.ev_count + 1;
        e->off = (int)(addr - (uintptr_t)W.page);
        e->rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
        e->after_valid = 0;
        e->owner_ok = 0;
        W.current_event = W.ev_count;
        W.ev_count++;
    } else {
        W.ev_truncated = 1;
        W.current_event = -1;
    }
    (void)syscall(SYS_mprotect, W.page, PAGE_BYTES, PROT_READ | PROT_WRITE);
    uc->uc_mcontext.gregs[REG_EFL] |= (1ULL << 8); /* TF：执行一条指令后 #DB */
}

static void guard_trap(int sig, siginfo_t *si, void *ctx) {
    (void)sig;
    (void)si;
    ucontext_t *uc = (ucontext_t *)ctx;
    uc->uc_mcontext.gregs[REG_EFL] &= ~(1ULL << 8);
    if (W.current_event >= 0 && W.current_event < W.ev_count) {
        struct wevent *e = &W.events[W.current_event];
        memcpy(e->after, W.page, OUT_BYTES);
        e->after_valid = 1;
    }
    (void)syscall(SYS_mprotect, W.page, PAGE_BYTES, PROT_READ); /* 重新武装 */
}

static void hex_encode(const unsigned char *src, size_t n, char *dst) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        dst[i * 2] = digits[src[i] >> 4];
        dst[i * 2 + 1] = digits[src[i] & 15];
    }
    dst[n * 2] = '\0';
}

static int describe_owner(uintptr_t addr, char *path, size_t path_size, uintptr_t *offset) {
    Dl_info info;
    if (dladdr((void *)addr, &info) == 0 || info.dli_fbase == NULL || info.dli_fname == NULL) {
        return -1;
    }
    char resolved[PATH_MAX];
    if (realpath(info.dli_fname, resolved) == NULL) return -1;
    if (strchr(resolved, '\t') != NULL || strchr(resolved, '\n') != NULL
        || strchr(resolved, '\r') != NULL) {
        return -1;
    }
    if (strlen(resolved) + 1 > path_size) return -1;
    snprintf(path, path_size, "%s", resolved);
    *offset = addr - (uintptr_t)info.dli_fbase;
    return 0;
}

static int read_page_perms(unsigned char *page, char out[5]) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (maps == NULL) return -1;
    char line[1024];
    int found = -1;
    uintptr_t target = (uintptr_t)page;
    while (fgets(line, (int)sizeof(line), maps) != NULL) {
        unsigned long start = 0;
        unsigned long end = 0;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) == 3
            && (uintptr_t)start <= target && target < (uintptr_t)end) {
            memcpy(out, perms, 4);
            out[4] = '\0';
            found = 0;
            break;
        }
    }
    (void)fclose(maps);
    return found;
}

static void werror(const char *category) {
    printf("werror\t%s\n", category);
}

static void *get_handle(const char *path) {
    for (int i = 0; i < handle_count; i++) {
        if (strcmp(handles[i].path, path) == 0) return handles[i].handle;
    }
    if (handle_count >= MAX_HANDLES) return NULL;
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) return NULL;
    snprintf(handles[handle_count].path, sizeof(handles[handle_count].path), "%s", path);
    handles[handle_count].handle = handle;
    handle_count++;
    return handle;
}

static int parse_range(const char *text, int low, int high, int *value) {
    if (text == NULL || *text == '\0') return -1;
    for (const char *q = text; *q != '\0'; q++) {
        if (*q < '0' || *q > '9') return -1;
    }
    errno = 0;
    char *end = NULL;
    long parsed = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed < low || parsed > high) return -1;
    *value = (int)parsed;
    return 0;
}

static int split_tsv(char *line, char *fields[6]) {
    int count = 0;
    char *cursor = line;
    while (count < 6) {
        fields[count++] = cursor;
        char *tab = strchr(cursor, '\t');
        if (tab == NULL) break;
        *tab = '\0';
        cursor = tab + 1;
    }
    return count;
}

static int run_call(int index, const char *path, const char *call_id, const char *version,
                    int count, int spread, int gain) {
    void *handle = get_handle(path);
    if (handle == NULL) {
        werror("open");
        return 4;
    }

    dlerror();
    void *address = strcmp(version, "default") == 0
        ? dlsym(handle, "heat_read")
        : dlvsym(handle, "heat_read", version);
    const char *dlerror_text = dlerror();
    if (dlerror_text != NULL || address == NULL) {
        werror("symbol");
        return 4;
    }

    char owner[PATH_MAX];
    uintptr_t bind_offset = 0;
    if (describe_owner((uintptr_t)address, owner, sizeof(owner), &bind_offset) != 0) {
        werror("owner");
        return 4;
    }
    if (strcmp(version, "default") != 0 && strcmp(version, "HEAT_1.0") != 0
        && strcmp(version, "HEAT_2.0") != 0) {
        werror("version");
        return 4;
    }

    unsigned char *page = (unsigned char *)mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
                                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        werror("internal");
        return 4;
    }

    struct sample_out initial = { -991, -992, -993 };
    memcpy(page, &initial, OUT_BYTES);

    memset(&W, 0, sizeof(W));
    W.armed = 1;
    W.index = index;
    W.page = page;
    W.current_event = -1;

    meter_fn invoke = NULL;
    _Static_assert(sizeof(invoke) == sizeof(address), "function pointer layout");
    memcpy(&invoke, &address, sizeof(invoke));

    (void)syscall(SYS_mprotect, page, PAGE_BYTES, PROT_READ); /* 武装只读守卫 */
    const int status = invoke(count, spread, gain, (struct sample_out *)page);
    W.armed = 0; /* 调用已返回：后续解析不再记录保护调用 */

    char perms[5] = "????";
    if (read_page_perms(page, perms) != 0) {
        perms[0] = perms[1] = perms[2] = perms[3] = '?';
        perms[4] = '\0';
    }
    struct sample_out final_out;
    memcpy(&final_out, page, OUT_BYTES);

    /* 正常上下文中补读指令字节并解析每个事件 RIP 的构件归属。 */
    for (int i = 0; i < W.ev_count; i++) {
        struct wevent *e = &W.events[i];
        memcpy(e->instr, (const void *)e->rip, INSTR_BYTES);
        if (describe_owner(e->rip, e->owner, sizeof(e->owner), &e->owner_off) == 0) {
            e->owner_ok = 1;
        }
    }
    for (int i = 0; i < W.me_count; i++) {
        struct mevent *m = &W.protects[i];
        memcpy(m->caller_instr, (const void *)m->caller, INSTR_BYTES);
        if (describe_owner(m->caller, m->owner, sizeof(m->owner), &m->owner_off) == 0) {
            m->owner_ok = 1;
        }
    }

    char initial_hex[OUT_BYTES * 2 + 1];
    char final_hex[OUT_BYTES * 2 + 1];
    char instr_hex[INSTR_BYTES * 2 + 1];
    char after_hex[OUT_BYTES * 2 + 1];
    char caller_hex[INSTR_BYTES * 2 + 1];
    hex_encode((const unsigned char *)&initial, OUT_BYTES, initial_hex);
    hex_encode((const unsigned char *)&final_out, OUT_BYTES, final_hex);

    printf("wcall\t%d\t%s\t%s\t%lx\t%s\t%d\t%d\t%d\t%d\t%s\t%s\t%s\t%d\t%d\t%d\n",
           index, call_id, version, (unsigned long)bind_offset, owner,
           status, final_out.reading, final_out.flags, final_out.scale,
           initial_hex, final_hex, perms, W.ev_count, W.ev_truncated, W.me_count);

    for (int i = 0; i < W.ev_count; i++) {
        struct wevent *e = &W.events[i];
        hex_encode(e->instr, INSTR_BYTES, instr_hex);
        if (e->after_valid) hex_encode(e->after, OUT_BYTES, after_hex);
        else snprintf(after_hex, sizeof(after_hex), "%0*d", OUT_BYTES * 2, 0);
        if (e->owner_ok) {
            printf("wevent\t%d\t%d\t%d\t%016lx\t%lx\t%s\t%s\t%s\n",
                   index, e->seq, e->off, (unsigned long)e->rip,
                   (unsigned long)e->owner_off, e->owner, instr_hex, after_hex);
        } else {
            printf("wevent\t%d\t%d\t%d\t%016lx\t-\t-\t%s\t%s\n",
                   index, e->seq, e->off, (unsigned long)e->rip, instr_hex, after_hex);
        }
    }
    for (int i = 0; i < W.me_count; i++) {
        struct mevent *m = &W.protects[i];
        hex_encode(m->caller_instr, INSTR_BYTES, caller_hex);
        if (m->owner_ok) {
            printf("mevent\t%d\t%d\t%lx\t%zu\t%d\t%016lx\t%lx\t%s\t%s\n",
                   index, m->seq, (unsigned long)m->addr_off, m->len, m->prot,
                   (unsigned long)m->caller, (unsigned long)m->owner_off,
                   m->owner, caller_hex);
        } else {
            printf("mevent\t%d\t%d\t%lx\t%zu\t%d\t%016lx\t-\t-\t%s\n",
                   index, m->seq, (unsigned long)m->addr_off, m->len, m->prot,
                   (unsigned long)m->caller, caller_hex);
        }
    }
    fflush(stdout);

    W.page = NULL;
    (void)munmap(page, PAGE_BYTES);
    return 0;
}

int main(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = guard_segv;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, NULL) != 0) {
        werror("signal");
        return 4;
    }
    action.sa_sigaction = guard_trap;
    if (sigaction(SIGTRAP, &action, NULL) != 0) {
        werror("signal");
        return 4;
    }

    printf("wopen\t%s\t%d\n", WITNESS_PROTOCOL, PAGE_BYTES);
    fflush(stdout);

    char *line = NULL;
    size_t capacity = 0;
    int calls = 0;
    int exit_code = 0;
    while (getline(&line, &capacity, stdin) != -1) {
        size_t length = strlen(line);
        if (length > 0 && line[length - 1] == '\n') line[--length] = '\0';
        if (length == 0) continue;

        char *fields[6];
        int field_count = split_tsv(line, fields);
        if (field_count != 6) {
            werror("record");
            exit_code = 4;
            break;
        }
        const char *path = fields[0];
        const char *call_id = fields[1];
        const char *version = fields[2];
        int count = 0, spread = 0, gain = 0;
        if (parse_range(fields[3], 0, 4500, &count) != 0
            || parse_range(fields[4], 0, 50, &spread) != 0
            || parse_range(fields[5], 50, 150, &gain) != 0
            || strlen(call_id) == 0 || strlen(call_id) > 39
            || (strcmp(version, "default") != 0
                && strcmp(version, "HEAT_1.0") != 0
                && strcmp(version, "HEAT_2.0") != 0)
            || strchr(path, '\t') != NULL || strchr(path, '\r') != NULL) {
            werror("input");
            exit_code = 4;
            break;
        }
        if (++calls > MAX_CALLS) {
            werror("input");
            exit_code = 4;
            break;
        }
        int rc = run_call(calls - 1, path, call_id, version, count, spread, gain);
        if (rc != 0) {
            exit_code = rc;
            break;
        }
    }
    if (exit_code == 0 && ferror(stdin)) {
        werror("record");
        exit_code = 4;
    }
    free(line);
    for (int i = 0; i < handle_count; i++) {
        if (handles[i].handle != NULL) (void)dlclose(handles[i].handle);
    }
    if (exit_code == 0) {
        printf("wclose\t%d\n", calls);
        fflush(stdout);
    }
    return exit_code;
}
