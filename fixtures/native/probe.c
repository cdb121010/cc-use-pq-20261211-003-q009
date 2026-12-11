
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct sample_out {
    int32_t reading;
    int32_t flags;
    int32_t scale;
};
typedef int (*meter)(int32_t, int32_t, int32_t, struct sample_out *);

static int error(const char *category) {
    printf("error\t%s\n", category);
    return 4;
}

static int read_one(const char *label, void *handle, int32_t a, int32_t b, int32_t c) {
    dlerror();
    void *address = strcmp(label, "default") == 0
        ? dlsym(handle, "heat_read") : dlvsym(handle, "heat_read", label);
    const char *error_text = dlerror();
    if (error_text != NULL || address == NULL) {
        printf("missing\t%s\n", label);
        return 0;
    }

    Dl_info info;
    if (dladdr(address, &info) == 0 || info.dli_fbase == NULL) return error("no-owner");
    char resolved[PATH_MAX];
    if (!realpath(info.dli_fname, resolved)) return error("owner-path");
    if (strchr(resolved, '\t') || strchr(resolved, '\n') || strchr(resolved, '\r')) return error("owner-format");
    uintptr_t offset = (uintptr_t)address - (uintptr_t)info.dli_fbase;
    struct sample_out out = { -991, -992, -993 };
    meter invoke = NULL;
    _Static_assert(sizeof(invoke) == sizeof(address), "function pointer layout");
    memcpy(&invoke, &address, sizeof(invoke));
    const int status = invoke(a, b, c, &out);
    printf("sample\t%s\t%" PRIxPTR "\t%s\t%d\t%d\t%d\t%d\n",
        label, offset, resolved, status, out.reading, out.flags, out.scale);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return error("argument");
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) return error("open");
    printf("opened\n");
    int a, b, c;
    char version[24];
    size_t samples = 0;
    while (scanf("%23s %d %d %d", version, &a, &b, &c) == 4) {
        if (++samples > 96 || a < 0 || a > 4500 || b < 0 || b > 50 || c < 50 || c > 150) {
            dlclose(handle);
            return error("input");
        }
        if (strcmp(version, "default") && strcmp(version, "HEAT_1.0") && strcmp(version, "HEAT_2.0")) {
            dlclose(handle);
            return error("version");
        }
        if (read_one(version, handle, a, b, c)) {
            dlclose(handle);
            return 4;
        }
    }
    if (!feof(stdin)) {
        dlclose(handle);
        return error("record");
    }
    if (dlclose(handle) != 0) return error("close");
    printf("closed\t%zu\n", samples);
    return 0;
}

