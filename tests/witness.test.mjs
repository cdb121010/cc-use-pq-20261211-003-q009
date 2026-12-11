
import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runWitnessFile, showWitness } from '../src/witness/service.mjs';
import { WitnessLedger, attestWitness, verifyWitnessSession } from '../src/witness/archive.mjs';
import { readWitnessPlan, normalizeWitnessPlan, witnessCallBudget, witnessArtifactFile } from '../src/witness/manifest.mjs';
import { analyzeWitness, storeWidth, observationFromDocument } from '../src/witness/analyze.mjs';
import { imageBytes } from '../src/elf/image.mjs';
import { canonical, sha } from '../src/common.mjs';
import { cli, folder } from './support.mjs';

const demoPlanPath = new URL('../fixtures/witness-drill.json', import.meta.url).pathname;

async function runDemo(store) {
    return runWitnessFile(store, demoPlanPath, { timeoutMs: 3000 });
}

test('witness manifest enforces schema, unique calls and project-built artifacts', async () => {
    const plan = await readWitnessPlan(demoPlanPath);
    assert.equal(plan.calls.length, 3);
    assert.equal(witnessCallBudget, 16 * 1024);
    const base = structuredClone(plan);
    assert.throws(() => normalizeWitnessPlan({ ...base, schema: 2 }), { code: 'input' });
    assert.throws(() => normalizeWitnessPlan({ ...base, calls: [{ ...base.calls[0], id: 'dup' }, { ...base.calls[0], id: 'dup' }] }),
        { code: 'input' });
    assert.throws(() => normalizeWitnessPlan({ ...base, calls: [{ ...base.calls[0], artifact: 'foreign' }] }),
        { code: 'input' });
    assert.throws(() => normalizeWitnessPlan({ ...base, calls: [{ ...base.calls[0], count: 4501 }] }),
        { code: 'input' });
    assert.throws(() => normalizeWitnessPlan({ ...base, calls: [{ ...base.calls[0], version: 'HEAT_9.9' }] }),
        { code: 'input' });
});

test('x86 store width helper recognizes the fixture stores', () => {
    assert.equal(storeWidth('c701314c5244c7410407000000c74108'), 4); // movl $imm,(%rcx)
    assert.equal(storeWidth('8901895104897108b809000000c30faf'), 4); // mov %r32,(...)
    assert.equal(storeWidth('c6010190909090909090909090909090'), 1); // movb
    assert.equal(storeWidth('48890190909090909090909090909090'), 8); // mov %r64,(...)
    assert.equal(storeWidth('66890190909090909090909090909090'), 2); // mov %r16
});

test('three same-final-field rejections plus a legal write yield distinct witness conclusions in one process', async (t) => {
    const store = await folder(t);
    const result = await runDemo(store);
    assert.equal(result.calls.length, 3);
    const [restore, blind, legal] = result.calls;

    // 调用一：内部演练构件确实写入并还原——终值相同也要给出“已证写入”。
    assert.equal(restore.id, 'drill-restore-over');
    assert.equal(restore.qualification, 'expected-denial');
    assert.deepEqual(restore.output, { reading: -991, flags: -992, scale: -993 });
    assert.equal(restore.witnessVerdict, 'transient-write-proven');
    assert.equal(restore.witnessReason, 'denial-write-then-restore');
    assert.equal(restore.coverage, 'complete');
    assert.equal(restore.restored, true);
    assert.deepEqual(restore.touchedFields, ['reading', 'flags', 'scale']);
    assert.equal(restore.writeEvents, 6);
    assert.ok(restore.witnessBytes <= witnessCallBudget);
    const markerEvent = restore.codeSites.find((site) => site.after?.reading === 1146244145);
    assert.ok(markerEvent, '写后快照中应出现演练标记 0x44524c31');
    assert.deepEqual(restore.codeSites.map((site) => site.offset), [0, 4, 8, 0, 4, 8]);
    for (const site of restore.codeSites) {
        assert.equal(site.site.bytesMatch, true, '指令字节须与归档 ELF 一致');
        assert.equal(site.site.symbol.version, 'HEAT_2.0');
        assert.equal(site.site.symbol.name, 'heat_read');
        assert.ok(site.site.fileOffset > 0);
        assert.equal(site.site.section, '.text');
        assert.ok(site.site.symbol.delta >= 0);
    }
    assert.equal(restore.codeSites[0].site.symbol.delta, 16);
    assert.equal(restore.image, '1c6928fdc60498206fced088b936dc4ca9f0e54f88fcd6246e677f48784a88c9');

    // 调用二：同样量程拒绝、同样终值，但守卫被构件内 mprotect 解除——只能 unknown。
    assert.equal(blind.id, 'drill-blind-over');
    assert.equal(blind.qualification, 'expected-denial');
    assert.deepEqual(blind.output, { reading: -991, flags: -992, scale: -993 });
    assert.equal(blind.witnessVerdict, 'unknown');
    assert.equal(blind.witnessReason, 'guard-coverage-lost');
    assert.equal(blind.coverage, 'incomplete');
    assert.equal(blind.writeEvents, 0);
    assert.equal(blind.mapsPerms, 'rw-p');
    assert.equal(blind.protectionEvents, 1);
    assert.ok(blind.witnessBytes <= witnessCallBudget);
    assert.equal(blind.gaps.length, 1);
    assert.deepEqual([blind.gaps[0].start, blind.gaps[0].end], [0, 12]);
    assert.equal(blind.gaps[0].reasonCode, 'in-call-protection-removal');
    const protectSite = blind.protectionSites[0];
    assert.equal(protectSite.prot, 3);
    assert.equal(protectSite.site.bytesMatch, true);
    assert.equal(protectSite.site.symbol.version, 'HEAT_2.0');
    assert.equal(protectSite.site.symbol.delta, 53);
    assert.equal(blind.image, '4b0edad46e01a280cd8792cf377e457b443158a15b220e81429b30e93a890421');

    // 调用三：随后的合法写出仍通过原有资格，且见证只记录 candidate 自己的写入。
    assert.equal(legal.id, 'legal-boost');
    assert.equal(legal.artifact, 'candidate');
    assert.equal(legal.qualification, 'qualified');
    assert.equal(legal.output.reading, 4471);
    assert.deepEqual(legal.qualificationDetail.expected, { status: 0, reading: 4471, flags: 0, scale: 100 });
    assert.equal(legal.witnessVerdict, 'legal-fill-observed');
    assert.equal(legal.writeEvents, 3);
    assert.ok(legal.witnessBytes <= witnessCallBudget);
    assert.equal(legal.image, '3acaecc78466c9b6c6ecbaaf993129178253e4fe4c78eba71411f7865598a3db');
    for (const site of legal.codeSites) {
        assert.equal(site.site.bytesMatch, true);
        assert.equal(site.site.symbol.version, 'HEAT_2.0');
        assert.equal(site.site.symbol.name, 'heat_read');
    }
    // 同一探针进程里的拒绝痕迹不得串到正常读数：每个调用的站点都属于各自构件。
    assert.ok(legal.codeSites.every((site) => site.site.offset !== null));
    const ledger = new WitnessLedger(store);
    const { session } = await ledger.read(result.id);
    assert.equal(session.calls.length, 3);
    const shown = await showWitness(store, result.id, 'legal-boost');
    assert.equal(shown.verified, true);
    assert.equal(shown.call.witness.verdict, 'legal-fill-observed');

    // 重跑同一清单使用相同二进制：编号稳定且复用归档对象。
    const rerun = await runDemo(store);
    assert.equal(rerun.id, result.id);
    assert.equal(rerun.reusedSession, true);
});

test('archived witness recomputes from retained ELF and rejects tampering', async (t) => {
    const store = await folder(t);
    const result = await runDemo(store);
    const ledger = new WitnessLedger(store);
    const { session, images } = await ledger.read(result.id);
    assert.equal(verifyWitnessSession(session, images).id, result.id);

    const sessionPath = join(store, 'witness-1', result.id + '.json');
    const tampered = JSON.parse(await readFile(sessionPath, 'utf8'));
    tampered.calls[0].witness.verdict = 'clean-confirmed';
    await writeFile(sessionPath, JSON.stringify(tampered) + '\n');
    await assert.rejects(ledger.read(result.id), { code: 'integrity' });

    // 损坏留存的构件原件同样无法通过重算。
    const fresh = await runDemo(await folder(t));
    const objectPath = join(store, 'elf-1', fresh.calls[1].image);
    await writeFile(objectPath, 'corrupted');
    await assert.rejects(new WitnessLedger(store).read(fresh.id), { code: 'integrity' });
});

test('CLI runs, archives and shows the witness sequence with structured failures', async (t) => {
    const store = await folder(t);
    const run = cli('witness', '--plan', 'fixtures/witness-drill.json', '--store', store);
    assert.equal(run.code, 0, JSON.stringify(run.error));
    assert.equal(run.result.calls.map((c) => c.witnessVerdict).join(','),
        'transient-write-proven,unknown,legal-fill-observed');
    const id = run.result.id;
    const shown = cli('witness', id, '--store', store);
    assert.equal(shown.code, 0, JSON.stringify(shown.error));
    assert.equal(shown.result.verified, true);
    const one = cli('witness', id, '--store', store, '--call', 'drill-blind-over');
    assert.equal(one.code, 0);
    assert.equal(one.result.call.witness.verdict, 'unknown');
    const bad = cli('witness', '--plan', 'fixtures/full.json', '--store', store);
    assert.equal(bad.code, 2);
    assert.equal(bad.error.code, 'input');
    const missing = cli('witness', 'a'.repeat(64), '--store', store);
    assert.equal(missing.code, 1);
    assert.equal(missing.error.code, 'not-found');
});

test('real candidate denial is confirmed untouched by the same guard', async (t) => {
    const store = await folder(t);
    const planPath = join(store, 'clean-plan.json');
    await writeFile(planPath, JSON.stringify({
        schema: 1, name: 'clean-denial',
        calls: [{ id: 'candidate-over', artifact: 'candidate', version: 'default',
            count: 4001, spread: 8, gain: 120 }],
    }));
    const result = await runWitnessFile(store, planPath, { timeoutMs: 3000 });
    const call = result.calls[0];
    assert.equal(call.qualification, 'expected-denial');
    assert.equal(call.witnessVerdict, 'clean-confirmed');
    assert.equal(call.witnessReason, 'guard-complete-zero-write-events');
    assert.equal(call.writeEvents, 0);
    assert.equal(call.mapsPerms, 'r--p');
    assert.ok(call.witnessBytes <= witnessCallBudget);
});

test('attestation enforces the 16 KiB per-call witness budget fail-closed', async () => {
    const bytes = await imageBytes(witnessArtifactFile('drill-restore'));
    const owner = '/tmp/heat-meter-test/drill-restore.so';
    const events = Array.from({ length: 64 }, (_, index) => ({
        seq: index + 1, off: (index % 3) * 4, ripOffset: 0x1130, owner,
        instr: 'c701314c5244c7410407000000c74108', after: '314c524420fcffff1ffcffff',
    }));
    const trace = {
        index: 0, callId: 'big', version: 'default', owner, bindOffset: 0x1120,
        returnStatus: 9, output: { reading: -991, flags: -992, scale: -993 },
        initialHex: '21fcffff20fcffff1ffcffff', finalHex: '21fcffff20fcffff1ffcffff',
        mapPerms: 'r--p', truncated: false, events, protections: [],
    };
    const plan = { schema: 1, name: 'budget-plan', calls: [{
        id: 'big', artifact: 'drill-restore', version: 'default', count: 4001, spread: 8, gain: 120,
    }] };
    const run = { probeHash: 'a'.repeat(64), traces: [trace],
        artifacts: [{ name: 'drill-restore', path: owner, bytes, image: sha(bytes) }] };
    assert.throws(() => attestWitness({ plan, run }), { code: 'archive-budget' });
});

test('classifier reports clean, truncation and guard-loss unknowns from traces', async () => {
    const plan = await readWitnessPlan(demoPlanPath);
    assert.equal(plan.calls.length, 3);
    const restoreBytes = await imageBytes(witnessArtifactFile('drill-restore'));
    const denialQual = { status: 'expected-denial' };

    const cleanTrace = {
        owner: '/x/drill-restore.so', initialHex: '21fcffff20fcffff1ffcffff',
        finalHex: '21fcffff20fcffff1ffcffff', mapPerms: 'r--p', truncated: false,
        events: [], protections: [],
    };
    const clean = analyzeWitness(cleanTrace, restoreBytes, denialQual);
    assert.equal(clean.verdict, 'clean-confirmed');
    assert.equal(clean.coverage, 'complete');

    const truncated = analyzeWitness({ ...cleanTrace, truncated: true }, restoreBytes, denialQual);
    assert.equal(truncated.verdict, 'unknown');
    assert.equal(truncated.reason, 'event-budget-truncated');
    assert.deepEqual([truncated.gaps[0].start, truncated.gaps[0].end], [0, 12]);

    const lost = analyzeWitness({ ...cleanTrace, mapPerms: 'rw-p',
        protections: [{ seq: 1, addrOff: 0, len: 4096, prot: 3, callerOffset: null, owner: null, callerInstr: null }] },
        restoreBytes, denialQual);
    assert.equal(lost.verdict, 'unknown');
    assert.equal(lost.reason, 'guard-coverage-lost');
    assert.equal(lost.gaps[0].reasonCode, 'in-call-protection-removal');

    // 文档可重建为同一观察并得到相同结论（归档重算路径）。
    const doc = analyzeWitness({
        ...cleanTrace,
        events: [{ seq: 1, off: 0, ripOffset: 0x1130, owner: cleanTrace.owner,
            instr: 'c701314c5244c7410407000000c74108', after: '314c524420fcffff1ffcffff' }],
    }, restoreBytes, denialQual);
    assert.equal(doc.verdict, 'transient-write-proven');
    const rebuilt = analyzeWitness(observationFromDocument(doc, cleanTrace.owner), restoreBytes, denialQual);
    assert.equal(canonical(rebuilt) === canonical(doc), true);
    assert.ok(canonical(doc).length <= witnessCallBudget);
});
