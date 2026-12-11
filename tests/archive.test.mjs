
import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile, readdir, mkdir, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { Ledger } from '../src/archive/receipts.mjs';
import { makePacket, savePacket, acceptPacket, verifyPacket } from '../src/archive/packet.mjs';
import { runOne, replay } from '../src/qualify/service.mjs';
import { inspectOutcome, locate, outcomeIndex } from '../src/qualify/workbench.mjs';
import { fingerprint } from '../src/common.mjs';
import { folder, full, oldOnly, quiet, cli } from './support.mjs';

test('concurrent replay with the same input archives just one original and receipt', async (t) => {
    const store = new Ledger(await folder(t));
    const [a, b] = await Promise.all([runOne(store, 'candidate', full), runOne(store, 'candidate', full)]);
    assert.equal(a.receipt.id, b.receipt.id);
    assert.equal(Number(a.reusedReceipt) + Number(b.reusedReceipt), 1);
    assert.equal(Number(a.reusedBytes) + Number(b.reusedBytes), 1);
    assert.deepEqual(await readdir(store.objects), [a.receipt.image.sha256]);
    assert.deepEqual(await readdir(store.receipts), [a.receipt.id + '.json']);
    const copy = await store.read(a.receipt.id);
    assert.deepEqual(copy.receipt, a.receipt);
    const result = await replay(store, a.receipt.id);
    assert.equal(result.exact, true);
    assert.equal(result.comparison.result.behaviorChanges, 0);
});

test('packet preserves each distinct original, reuses shared bytes and imports without running them', async (t) => {
    const directory = await folder(t);
    const first = new Ledger(join(directory, 'first'));
    const second = new Ledger(join(directory, 'second'));
    const a = (await runOne(first, 'candidate', full)).receipt;
    const b = (await runOne(first, 'candidate', quiet)).receipt;
    const c = (await runOne(first, 'legacy', oldOnly)).receipt;
    const packet = await makePacket(first, [b.id, a.id, c.id]);
    assert.equal(packet.receipts.length, 3);
    assert.equal(packet.originals.length, 2);
    assert.equal(packet.id, (await makePacket(first, [c.id, a.id, b.id])).id);
    const path = join(directory, 'handoff.json');
    const output = await savePacket(path, packet);
    assert.equal(output.id, packet.id);
    assert.ok(output.bytes > 20_000);
    const imported = await acceptPacket(second, path);
    assert.equal(imported.registered.length, 3);
    assert.equal(imported.registered.every(({ reused }) => !reused), true);
    assert.equal((await second.read(a.id)).receipt.image.sha256, a.image.sha256);
    assert.deepEqual((await second.read(b.id)).receipt.decision, b.decision);
    const repeated = await acceptPacket(second, path);
    assert.equal(repeated.registered.every(({ reused }) => reused), true);
});

test('corruption and unknown packet bytes fail before a new receipt is added', async (t) => {
    const directory = await folder(t);
    const store = new Ledger(join(directory, 'working'));
    const other = new Ledger(join(directory, 'empty'));
    const one = (await runOne(store, 'candidate', full)).receipt;
    const packet = await makePacket(store, [one.id]);
    const next = structuredClone(packet);
    next.originals[0].bytes = Buffer.from('wrong binary').toString('base64');
    const { id, ...body } = next;
    const resigned = { ...body, id: fingerprint(body) };
    assert.notEqual(id, resigned.id);
    assert.throws(() => verifyPacket(resigned), { code: 'packet' });
    const path = join(directory, 'corrupt.json');
    await writeFile(path, JSON.stringify(resigned));
    await assert.rejects(acceptPacket(other, path), { code: 'packet' });
    await assert.rejects(other.read(one.id), { code: 'not-found' });
    await assert.rejects(makePacket(store, [one.id, one.id]), { code: 'input' });
});

test('index can continue past damaged originals without misreporting the stored verdict', async (t) => {
    const ledger = new Ledger(await folder(t));
    const clean = (await runOne(ledger, 'candidate', full)).receipt;
    const old = (await runOne(ledger, 'legacy', oldOnly)).receipt;
    const target = join(ledger.objects, old.image.sha256);
    await writeFile(target, 'corrupted');
    await assert.rejects(ledger.read(old.id), { code: 'integrity' });
    const early = await ledger.list({ limit: 1 });
    const late = await ledger.list({ after: early.next, limit: 1 });
    const rows = [...early.items, ...late.items];
    assert.equal(rows.length, 2);
    assert.equal(rows.find((item) => item.id === clean.id).valid, true);
    assert.equal(rows.find((item) => item.id === old.id).valid, false);
    assert.equal(late.next, null);
    await assert.rejects(runOne(ledger, 'legacy', oldOnly), { code: 'integrity' });
    assert.equal(await readFile(target, 'utf8'), 'corrupted');
});

test('archive blocks dangling and linked evidence paths', async (t) => {
    const path = await folder(t);
    const ledger = new Ledger(join(path, 'archive'));
    await assert.rejects(ledger.read('a'.repeat(64)), { code: 'not-found' });
    await assert.rejects(ledger.read('../file'), { code: 'input' });
    await mkdir(ledger.receipts, { recursive: true });
    await mkdir(ledger.objects, { recursive: true });
    const foreign = join(path, 'other');
    await writeFile(foreign, '{"test":true}');
    await symlink(foreign, join(ledger.receipts, 'a'.repeat(64) + '.json'));
    await assert.rejects(ledger.read('a'.repeat(64)), { code: 'integrity' });
    assert.equal(await readFile(foreign, 'utf8'), '{"test":true}');
});

test('analysis points to the original version at the actual drifting instruction body', async (t) => {
    const ledger = new Ledger(await folder(t));
    const a = (await runOne(ledger, 'candidate', full)).receipt;
    const b = (await runOne(ledger, 'drift', full)).receipt;
    const old = (await runOne(ledger, 'legacy', full)).receipt;
    const code = await inspectOutcome(ledger, b.id, 'boost', 'default', 24);
    assert.equal(code.program.version, 'HEAT_2.0');
    assert.equal(code.row.output.reading, code.row.expected.reading + 3);
    assert.equal(code.program.section, '.text');
    const differentiated = await locate(ledger, a.id, b.id);
    assert.equal(differentiated.inspection.key, 'boost/default');
    assert.equal(differentiated.inspection.code.sameBody, false);
    const identical = await locate(ledger, a.id, a.id, 'boost/default');
    assert.equal(identical.inspection.code.comparison, 'same-body');
    const unavailable = await locate(ledger, a.id, old.id);
    assert.equal(unavailable.inspection.code.comparable, false);
    assert.deepEqual(unavailable.inspection.code.missing, ['right']);
    const queue = outcomeIndex(b, 1);
    assert.equal(queue.groups[0].outcomes['output-mismatch'], 2);
    assert.deepEqual(queue.groups[0].scenarios, ['boost']);
});

test('CLI returns clean structured failures and excludes different plan comparisons', async (t) => {
    const store = await folder(t);
    const good = cli('run', 'candidate', '--plan', 'fixtures/full.json', '--store', store);
    const short = cli('run', 'candidate', '--plan', 'fixtures/quiet.json', '--store', store);
    assert.equal(good.code, 0);
    assert.equal(short.result.verdict, 'insufficient');
    const report = cli('compare', good.result.id, short.result.id, '--store', store);
    assert.equal(report.result.result, null);
    assert.deepEqual(report.result.excluded, ['input']);
    const bad = cli('run', 'other', '--plan', 'fixtures/full.json', '--store', store);
    assert.equal(bad.code, 2);
    assert.equal(bad.error.code, 'input');
    assert.equal(cli('list', '--store', store, '--limit', '0').code, 2);
    assert.equal(cli('list', '--store', store, '--store', store).code, 2);
    assert.equal(cli('inspect', good.result.id, '--store', store, '--scenario', 'never').error.code, 'not-found');
});

