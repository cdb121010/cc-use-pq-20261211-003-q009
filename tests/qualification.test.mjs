
import test from 'node:test';
import assert from 'node:assert/strict';
import { captureRun } from '../src/probe/session.mjs';
import { attest, verifyReceipt } from '../src/archive/contract.mjs';
import { decide, expectedValue } from '../src/qualify/decision.mjs';
import { compare, matrix } from '../src/qualify/matrix.mjs';
import { planCoverage, absent } from '../src/qualify/coverage.mjs';
import { readImage } from '../src/elf/image.mjs';
import { fingerprint } from '../src/common.mjs';
import { full, quiet, oldOnly, row } from './support.mjs';

async function run(name, plan = full) {
    const capture = await captureRun({ name, plan });
    return { ...capture, receipt: attest({ name, plan, ...capture }) };
}

test('full candidate, missing interface and numerical drift receive distinct verdicts', async () => {
    const [clean, legacy, drift] = await Promise.all(['candidate', 'legacy', 'drift'].map((name) => run(name)));
    assert.equal(clean.receipt.decision.verdict, 'qualified');
    assert.equal(clean.receipt.decision.controlledDenials, 2);
    assert.equal(clean.receipt.decision.acceptedCalls, 13);
    assert.equal(legacy.receipt.decision.verdict, 'incompatible');
    assert.equal(legacy.receipt.decision.failures.length, 10);
    assert.equal(drift.receipt.decision.verdict, 'rejected');
    assert.equal(drift.receipt.decision.failures.length, 4);
    assert.equal(row(drift.receipt, 'boost').output.reading, 4474);
    assert.deepEqual(row(drift.receipt, 'boost').differences, ['reading']);
    assert.equal(row(drift.receipt, 'boost', 'HEAT_1.0').status, 'qualified');
    assert.equal(row(drift.receipt, 'edge').status, 'output-mismatch');
    assert.equal(row(drift.receipt, 'over').status, 'expected-denial');
});

test('legacy witnesses can authorize its original scope but cannot authorize coexistence', async () => {
    const first = await run('legacy', oldOnly);
    const general = await run('legacy', full);
    assert.equal(first.receipt.decision.verdict, 'qualified');
    assert.deepEqual(first.receipt.decision.scope, ['HEAT_1.0']);
    assert.equal(first.receipt.decision.acceptedCalls, 2);
    assert.equal(general.receipt.decision.verdict, 'incompatible');
    assert.equal(compare(first.receipt, general.receipt).comparable, false);
    assert.deepEqual(compare(first.receipt, general.receipt).excluded, ['input']);
});

test('incomplete range samples never upgrade syntactically valid calls to a qualified driver', async () => {
    const result = await run('candidate', quiet);
    const { decision } = result.receipt;
    assert.equal(decision.verdict, 'insufficient');
    assert.equal(decision.acceptedCalls, 6);
    assert.equal(decision.failures.length, 0);
    assert.equal(decision.evidenceGaps.length, 6);
    assert.ok(decision.evidenceGaps.some((item) => item.condition === 'upper-bound'));
    const coverage = planCoverage(result.receipt);
    assert.equal(coverage.state, 'rerun-proposal');
    assert.equal(coverage.newScenarios.length, 3);
    assert.equal(coverage.remaining.length, 0);
    assert.deepEqual(coverage.candidatePlan.cases.slice(0, 2), quiet.cases);
    const covered = await run('candidate', coverage.candidatePlan);
    assert.equal(covered.receipt.decision.verdict, 'qualified');
    assert.equal(compare(result.receipt, covered.receipt).comparable, false);
});

test('coverage plan reports genuine failures and limits rather than implying approval', async () => {
    const drift = await run('drift');
    const plan = planCoverage(drift.receipt);
    assert.equal(plan.state, 'resolve-observed-failures');
    assert.equal(plan.candidatePlan, null);
    assert.equal(plan.previousFailures.length, 4);
    const base = quiet.cases[0];
    const repetitive = { ...quiet, cases: Array.from({ length: 32 }, (_, index) =>
        ({ ...base, id: 'same-' + index })) };
    const saturated = planCoverage((await run('candidate', repetitive)).receipt);
    assert.equal(saturated.state, 'budget-limited');
    assert.equal(saturated.candidatePlan, null);
    assert.deepEqual(absent(quiet.cases, 'HEAT_1.0'), []);
    assert.deepEqual(absent(quiet.cases, 'default'), ['upper-bound', 'denial', 'amplified']);
});

test('binding and output failures are tested independently despite equal numbers', async () => {
    const { bytes, capture } = await run('candidate');
    const image = readImage(bytes);
    const changed = structuredClone(capture);
    const zero = changed.rows[0];
    zero.address = changed.rows[1].address;
    zero.output = { ...capture.rows[0].output };
    const classification = decide(image, full, changed);
    const selected = classification.rows[0];
    assert.equal(selected.status, 'binding-unproven');
    assert.equal(selected.resolved, 'HEAT_1.0');
    assert.equal(selected.output.reading, selected.expected.reading);
    assert.equal(classification.verdict, 'rejected');
    const missing = structuredClone(capture);
    missing.rows[0] = { observed:'missing', scenario:'quiet', version:'default' };
    assert.equal(decide(image, full, missing).rows[0].status, 'declared-but-missing');
});

test('refusal must leave the provided output unchanged and keep the old mode independent', () => {
    const input = { count: 4001, spread: 8, gain: 120 };
    assert.deepEqual(expectedValue('HEAT_2.0', input), { status: 9, reading: -991, flags: -992, scale: -993 });
    assert.deepEqual(expectedValue('HEAT_1.0', input), { status: 0, reading: 32008, flags: 0, scale: 1 });
    const round = { count: 1, spread: 1, gain: 50 };
    assert.equal(expectedValue('HEAT_2.0', round).reading, 1);
    assert.throws(() => expectedValue('HEAT_3.0', round), { code: 'integrity' });
});

test('matrix separates first changed output from newer address or absent lookup', async () => {
    const [good, older, drift] = await Promise.all(['candidate', 'legacy', 'drift'].map((name) => run(name)));
    const result = matrix([good.receipt, older.receipt, drift.receipt]);
    assert.deepEqual(result.qualified, ['candidate']);
    assert.equal(result.pairs.length, 3);
    const absentSlot = result.pairs[0].result;
    assert.equal(absentSlot.first.key, 'quiet/default');
    assert.equal(absentSlot.first.after.output, null);
    const changed = result.pairs[1].result;
    assert.equal(changed.first.key, 'boost/default');
    assert.equal(changed.first.before.output.reading, 4471);
    assert.equal(changed.first.after.output.reading, 4474);
    assert.equal(changed.behaviorChanges, 4);
    assert.ok(changed.locationChanges >= 0);
    assert.throws(() => matrix([good.receipt, good.receipt]), { code: 'integrity' });
});

test('archive recomputes verdict and binary identity instead of trusting amended JSON', async () => {
    const baseline = await run('legacy');
    const { id, ...body } = baseline.receipt;
    assert.equal(verifyReceipt(baseline.receipt, baseline.bytes).id, id);
    const changed = { ...body, decision: { ...body.decision, verdict: 'qualified' } };
    const packaged = { ...changed, id: fingerprint(changed) };
    assert.throws(() => verifyReceipt(packaged, baseline.bytes), { code: 'integrity' });
    const other = await run('candidate');
    assert.throws(() => verifyReceipt(baseline.receipt, other.bytes), { code: 'integrity' });
    const wrongOrder = structuredClone(baseline.capture);
    wrongOrder.rows.reverse();
    assert.throws(() => attest({ name: 'legacy', plan: full, bytes: baseline.bytes, capture: wrongOrder }),
        { code: 'integrity' });
});

