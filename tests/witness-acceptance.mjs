
/*
 * 运行见证实测脚本：
 *   npm run witness
 * 用两个都返回量程拒绝、最终字段相同的本地构件（drill-restore 已证写入还原、
 * drill-blind 守卫被解除只能 unknown），随后在同一个 witness 探针进程里执行
 * 一次 candidate 合法写出；校验三态结论、代码区回指、16 KiB 单调用预算、
 * 归档重算与复制档案的离线验证。
 */
import assert from 'node:assert/strict';
import { mkdtemp, rm, cp } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { cli } from './support.mjs';

export async function runWitnessAcceptance(existingStore) {
    const ownStore = existingStore ?? await mkdtemp(join(tmpdir(), 'heat-witness-accept-'));
    const store = ownStore;
    const copyRoot = await mkdtemp(join(tmpdir(), 'heat-witness-copy-'));
    try {
        const run = cli('witness', '--plan', 'fixtures/witness-drill.json', '--store', store);
        assert.equal(run.code, 0, JSON.stringify(run.error));
        const result = run.result;
        const [restore, blind, legal] = result.calls;

        assert.equal(result.budgetLimitBytes, 16 * 1024);
        assert.deepEqual(result.calls.map((c) => [c.qualification, c.witnessVerdict]), [
            ['expected-denial', 'transient-write-proven'],
            ['expected-denial', 'unknown'],
            ['qualified', 'legal-fill-observed'],
        ]);

        // 构件一：末值同为哨兵，但见证证明发生过 6 次存储与逐字段还原。
        assert.equal(restore.writeEvents, 6);
        assert.deepEqual(restore.touchedFields, ['reading', 'flags', 'scale']);
        assert.equal(restore.restored, true);
        assert.ok(restore.witnessBytes <= 16 * 1024);
        assert.ok(restore.codeSites.some((s) => s.after?.reading === 1146244145),
            '写后快照应保留演练标记 0x44524c31');
        assert.ok(restore.codeSites.every((s) => s.site.bytesMatch
            && s.site.symbol.version === 'HEAT_2.0' && s.site.section === '.text'));
        assert.deepEqual(restore.codeSites.map((s) => s.site.symbol.delta), [16, 22, 29, 36, 38, 41]);

        // 构件二：同样拒绝、同样末值；守卫被其内部 mprotect 解除，只能未知。
        assert.equal(blind.writeEvents, 0);
        assert.equal(blind.witnessVerdict, 'unknown');
        assert.equal(blind.witnessReason, 'guard-coverage-lost');
        assert.equal(blind.coverage, 'incomplete');
        assert.equal(blind.mapsPerms, 'rw-p');
        assert.ok(blind.witnessBytes <= 16 * 1024);
        assert.equal(blind.gaps[0].start, 0);
        assert.equal(blind.gaps[0].end, 12);
        assert.equal(blind.gaps[0].reasonCode, 'in-call-protection-removal');
        assert.equal(blind.protectionSites[0].site.bytesMatch, true);
        assert.equal(blind.protectionSites[0].site.symbol.version, 'HEAT_2.0');
        assert.equal(blind.protectionSites[0].site.symbol.delta, 53);

        // 随后的合法写出：原有资格 qualified、读数 4471，且站点只属于 candidate。
        assert.equal(legal.qualification, 'qualified');
        assert.equal(legal.output.reading, 4471);
        assert.equal(legal.witnessVerdict, 'legal-fill-observed');
        assert.equal(legal.writeEvents, 3);
        assert.ok(legal.witnessBytes <= 16 * 1024);
        assert.ok(legal.codeSites.every((s) => s.site.bytesMatch
            && s.site.symbol.version === 'HEAT_2.0'));
        assert.notEqual(legal.image, restore.image);
        assert.notEqual(legal.image, blind.image);

        // 归档回查：编号重算资格与见证结论。
        const shown = cli('witness', result.id, '--store', store);
        assert.equal(shown.code, 0, JSON.stringify(shown.error));
        assert.equal(shown.result.verified, true);
        const blindCall = cli('witness', result.id, '--store', store, '--call', 'drill-blind-over');
        assert.equal(blindCall.code, 0);
        assert.equal(blindCall.result.call.witness.verdict, 'unknown');

        // 复制整套档案（会话 + elf-1 原件）到新目录，离线仍可重算。
        const copiedStore = join(copyRoot, 'store');
        await cp(store, copiedStore, { recursive: true });
        const copied = cli('witness', result.id, '--store', copiedStore);
        assert.equal(copied.code, 0, JSON.stringify(copied.error));
        assert.deepEqual(copied.result.calls.map((c) => c.witnessVerdict),
            ['transient-write-proven', 'unknown', 'legal-fill-observed']);

        const summary = {
            id: result.id,
            store,
            perCallBudgetBytes: result.calls.map((c) => c.witnessBytes),
            calls: result.calls.map((c) => ({
                id: c.id,
                artifact: c.artifact,
                image: c.image.slice(0, 12),
                qualification: c.qualification,
                witness: c.witnessVerdict,
                reason: c.witnessReason,
                coverage: c.coverage,
                touched: c.touchedFields,
                writeEvents: c.writeEvents,
                restored: c.restored,
                codeRegion: c.codeSites[0]?.site ? {
                    version: c.codeSites[0].site.symbol.version,
                    fileOffset: c.codeSites[0].site.fileOffset,
                    delta: c.codeSites[0].site.symbol.delta,
                    bytesMatch: c.codeSites[0].site.bytesMatch,
                } : null,
                gap: c.gaps[0] ? { segment: c.gaps[0].segment, reason: c.gaps[0].reasonCode } : null,
            })),
            archiveCopyVerified: true,
        };
        console.log('WITNESS OBSERVED ' + JSON.stringify(summary));
        return result;
    } finally {
        await rm(copyRoot, { recursive: true, force: true });
        if (ownStore) await rm(ownStore, { recursive: true, force: true });
    }
}

const isDirectRun = process.argv[1] !== undefined
    && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectRun) {
    try {
        await runWitnessAcceptance();
        console.log('WITNESS ACCEPTANCE OK');
    } catch (error) {
        console.error('WITNESS ACCEPTANCE FAILED');
        console.error(error instanceof Error ? error.stack : error);
        process.exitCode = 1;
    }
}
