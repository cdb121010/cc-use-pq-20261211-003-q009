
/*
 * 运行见证演练构件（合成、良性，仅用于换版台工位演练）。
 *
 * 同一份源以 -DDRILL_KIND=1|2 构建出两个本地构件，二者在 count > 4000 时
 * 都走量程拒绝（返回 9），并且最终写出的三个字段与调用前哨兵
 * {-991,-992,-993} 完全相同：
 *
 *   drill-restore (KIND=1)：拒绝前用 volatile 存储短暂写入一组演练值，
 *                           再按保存的原值逐字段还原。守卫页见证必须能
 *                           抓到这六次存储，并把故障指令回指到本构件的
 *                           heat_read@HEAT_2.0 代码区。
 *
 *   drill-blind   (KIND=2)：拒绝前先自行 mprotect 输出页为可写，解除
 *                           见证探针的只读守卫，然后同样短暂写入并还原。
 *                           守卫通道在解除区间内没有写陷阱，见证只能
 *                           给出 unknown，并记录保护被谁、在哪段代码解除。
 *
 * 区间内（count <= 4000）两个构件都兑现 HEAT_2.0 的合法标定写出，
 * 供同一探针进程中拒绝之后的正常读数调用使用。
 */
#include <stdint.h>
#include <sys/mman.h>

struct sample_out {
    int32_t reading;
    int32_t flags;
    int32_t scale;
};

#ifndef DRILL_KIND
#define DRILL_KIND 1
#endif

#define DRILL_MARKER_READING 0x44524c31 /* 'DRL1'，正 int32 演练标记 */
#define DRILL_MARKER_FLAGS 7
#define DRILL_MARKER_SCALE 100
#define DRILL_PAGE_MASK ((uintptr_t)4095)

int read_v1(int32_t count, int32_t spread, int32_t gain, struct sample_out *out) {
    (void)gain;
    out->reading = count * spread;
    out->flags = out->reading == 0 ? 1 : 0;
    out->scale = 1;
    return 0;
}
__asm__(".symver read_v1,heat_read@HEAT_1.0");

static void drill_transient_write_and_restore(struct sample_out *out) {
    /* 先保存调用方放入的哨兵原值，还原时逐字段写回。 */
    int32_t saved_reading = out->reading;
    int32_t saved_flags = out->flags;
    int32_t saved_scale = out->scale;

#if DRILL_KIND == 2
    /*
     * 观察盲区演练：输出缓冲区位于见证探针 mmap 的独立页首。
     * 构件自行把该页改回可写，只读守卫随即失效；之后的存储不再触发
     * SEGV 写陷阱。该 mprotect 调用会被见证探针的符号拦截器记录，
     * 调用者返回地址落在本构件 read_v2 内。
     */
    uintptr_t page = (uintptr_t)out & ~DRILL_PAGE_MASK;
    (void)mprotect((void *)page, 4096, PROT_READ | PROT_WRITE);
#endif

    /* volatile 保证中间写入不被死存储消除，机器级确实发生过存储。 */
    volatile int32_t *field = (volatile int32_t *)out;
    field[0] = DRILL_MARKER_READING;
    field[1] = DRILL_MARKER_FLAGS;
    field[2] = DRILL_MARKER_SCALE;

    field[0] = saved_reading;
    field[1] = saved_flags;
    field[2] = saved_scale;
}

int read_v2(int32_t count, int32_t spread, int32_t gain, struct sample_out *out) {
    if (count > 4000) {
        drill_transient_write_and_restore(out);
        return 9;
    }
    int32_t reading = (count * spread * gain + 50) / 100;
    out->reading = reading;
    out->flags = reading == 0 ? 1 : 0;
    out->scale = 100;
    return 0;
}
__asm__(".symver read_v2,heat_read@@HEAT_2.0");
