
import test from 'node:test';
import assert from 'node:assert/strict';
import { candidateFile, inspectArtifact, captureRun } from '../src/probe/session.mjs';
import { parseELF, fileSite, kind } from '../src/elf/format.mjs';
import { readImage, declared, pointAt, imageBytes } from '../src/elf/image.mjs';
import { imageReport, snippet } from '../src/elf/evidence.mjs';
import { versionDefinitions } from '../src/elf/versions.mjs';
import { parseProbe, validateObserved } from '../src/probe/transcript.mjs';
import { normalize, requests, wireSpec } from '../src/probe/inputs.mjs';
import { full, oldOnly } from './support.mjs';

test('ELF versions and defaults resolve to different executable coordinates', async () => {
    const bytes = await imageBytes(candidateFile('candidate'));
    const image = readImage(bytes);
    assert.equal(image.soname, 'heat-meter.so');
    assert.match(image.buildId, /^[a-f0-9]{40}$/u);
    assert.equal(image.exports.length, 2);
    const v1 = declared(image, 'HEAT_1.0');
    const v2 = declared(image, 'HEAT_2.0');
    assert.equal(v1.isDefault, false);
    assert.equal(v2.isDefault, true);
    assert.equal(declared(image, 'default').index, v2.index);
    assert.notEqual(v1.address, v2.address);
    assert.notEqual(v1.offset, v2.offset);
    assert.equal(pointAt(image, v1.address).version, 'HEAT_1.0');
    const layout = parseELF(bytes);
    assert.equal(fileSite(layout, v2.address, v2.length), v2.offset);
    assert.equal(fileSite(layout, 1, 4), null);
    const definitions = [...versionDefinitions(layout).values()];
    assert.deepEqual(definitions.find((version) => version.version === 'HEAT_2.0').parents, ['HEAT_1.0']);
    assert.ok(layout.sections.some((item) => item.type === kind.versym));
});

test('runtime ELF variants have a common soname but distinct full identities', async () => {
    const [a, b, c] = await Promise.all(['candidate', 'legacy', 'drift'].map(inspectArtifact));
    assert.equal(a.soname, b.soname);
    assert.equal(c.soname, a.soname);
    assert.equal(new Set([a.sha256, b.sha256, c.sha256]).size, 3);
    assert.equal(new Set([a.buildId, b.buildId, c.buildId]).size, 3);
    assert.equal(declared(b, 'HEAT_2.0'), null);
    assert.equal(declared(b, 'default'), null);
    assert.equal(declared(b, 'HEAT_1.0').version, 'HEAT_1.0');
    for (const entry of [a, b, c].flatMap(({ exports }) => exports)) {
        assert.equal(entry.section.name, '.text');
        assert.ok(entry.segment.permissions.includes('execute'));
        assert.equal(entry.bytesSha256.length, 64);
    }
});

test('malformed lengths, encoding, offsets and symbol version alignment fail safely', async () => {
    const source = await imageBytes(candidateFile('candidate'));
    assert.throws(() => readImage(source.subarray(0, 63)), { code: 'elf' });
    const wrongEndian = Buffer.from(source);
    wrongEndian[5] = 2;
    assert.throws(() => readImage(wrongEndian), { code: 'elf' });
    const huge = Buffer.from(source);
    huge.writeBigUInt64LE(2n ** 61n, 40);
    assert.throws(() => readImage(huge), { code: 'elf' });
    const layout = parseELF(source);
    const view = layout.sections.find((item) => item.type === kind.versym);
    const confused = Buffer.from(source);
    const lastHeader = Number(source.readBigUInt64LE(40)) + view.index * 64;
    confused.writeUInt32LE(0, lastHeader + 40);
    assert.throws(() => readImage(confused), { code: 'elf' });
    assert.throws(() => candidateFile('../foreign.so'), { code: 'input' });
});

test('GNU linked definitions reject truncation and impossible backward relationships', async () => {
    const source = await imageBytes(candidateFile('candidate'));
    const layout = parseELF(source);
    const view = layout.sections.find((section) => section.type === kind.verdef);
    const backwards = Buffer.from(source);
    backwards.writeUInt32LE(4, view.offset + 16);
    assert.throws(() => readImage(backwards), { code: 'elf' });
    const badName = Buffer.from(source);
    badName.writeUInt32LE(0xffffffff, view.offset + 20);
    assert.throws(() => readImage(badName), { code: 'elf' });
});

test('runtime probe binds default and explicit calls and reports actual guarded output', async () => {
    const { capture, bytes } = await captureRun({ name: 'candidate', plan: full });
    validateObserved(capture, full);
    const image = readImage(bytes);
    assert.equal(capture.image, image.sha256);
    assert.equal(capture.rows.length, 15);
    const current = capture.rows.filter((row) => row.scenario === 'boost');
    assert.equal(current[0].address, current[2].address);
    assert.notEqual(current[1].address, current[2].address);
    assert.equal(current[1].output.reading, 3577);
    assert.equal(current[2].output.reading, 4471);
    assert.equal(current[2].output.scale, 100);
    const refusal = capture.rows.find((row) => row.scenario === 'over' && row.version === 'default');
    assert.deepEqual(refusal.output, { status: 9, reading: -991, flags: -992, scale: -993 });
    assert.equal(pointAt(image, refusal.address).version, 'HEAT_2.0');
});

test('missing dynamic lookup and old successful lookup are independent evidence', async () => {
    const { capture, bytes } = await captureRun({ name: 'legacy', plan: oldOnly });
    assert.equal(capture.rows[0].observed, 'missing');
    assert.equal(capture.rows[1].observed, 'bound');
    assert.equal(capture.rows[2].observed, 'missing');
    const image = readImage(bytes);
    const symbol = pointAt(image, capture.rows[1].address);
    assert.equal(symbol.version, 'HEAT_1.0');
    const report = imageReport(bytes);
    const fragment = snippet(bytes, report.sha256,
        { resolved: symbol.version, fileOffset: symbol.offset }, 12);
    assert.equal(fragment.bytes.length, 24);
    assert.equal(fragment.section, '.text');
    assert.throws(() => snippet(bytes, '0'.repeat(64), { resolved: symbol.version, fileOffset: symbol.offset }, 12), { code: 'integrity' });
});

test('parser attributes the requested slots and rejects changed ownership and framing', () => {
    const expected = requests({ ...oldOnly, cases: oldOnly.cases.slice(0, 1) });
    const path = '/home/lab/meter.so';
    const response = [
        'opened',
        'missing\tdefault',
        'sample\tHEAT_1.0\t1ab0\t' + path + '\t0\t0\t1\t1',
        'missing\tHEAT_2.0',
        'closed\t3',
        '',
    ].join('\n');
    assert.equal(parseProbe(response, expected, path)[1].address, 0x1ab0);
    assert.throws(() => parseProbe(response.replace(path, '/tmp/other.so'), expected, path), { code: 'probe' });
    assert.throws(() => parseProbe(response.replace('closed\t3', 'closed\t2'), expected, path), { code: 'probe' });
    assert.throws(() => parseProbe(response.replace('missing\tdefault', 'missing\tHEAT_2.0'), expected, path), { code: 'probe' });
    assert.throws(() => parseProbe(response.replace('1ab0', '-4'), expected, path), { code: 'probe' });
    assert.throws(() => parseProbe(response.trim(), expected, path), { code: 'probe' });
});

test('case planner preserves input order and avoids injecting protocol tokens', () => {
    const base = normalize(oldOnly);
    const output = wireSpec(requests(base)).trim().split('\n');
    assert.equal(output[0], 'default 0 12 100');
    assert.equal(output[3], 'default 55 3 100');
    assert.equal(output.length, 6);
    const original = base.cases[0];
    assert.throws(() => normalize({ ...base, cases: [original, original] }), { code: 'input' });
    assert.throws(() => normalize({ ...base, cases: [{ ...original, id: 'a b' }] }), { code: 'input' });
    assert.throws(() => normalize({ ...base, cases: [{ ...original, gain: 200 }] }), { code: 'input' });
    assert.throws(() => normalize({ ...base, cases: [] }), { code: 'input' });
});

