
import { declared, pointAt } from '../elf/image.mjs';
import { validateObserved } from '../probe/transcript.mjs';
import { need } from '../common.mjs';
import { absent } from './coverage.mjs';

const untouched = { status: 9, reading: -991, flags: -992, scale: -993 };

export function expectedValue(version, input) {
    const { count, spread, gain } = input;
    const base = count * spread;
    if (version === 'HEAT_1.0') return { status: 0, reading: base, flags: Number(base === 0), scale: 1 };
    need(version === 'HEAT_2.0', 'integrity', '未知运行档位。');
    if (count > 4000) return { ...untouched };
    const reading = Math.floor((base * gain + 50) / 100);
    return { status: 0, reading, flags: Number(reading === 0), scale: 100 };
}

function targetedVersion(request) {
    return request === 'default' ? 'HEAT_2.0' : request;
}

function diagnose(row, image, input) {
    const claim = declared(image, row.version);
    const desired = targetedVersion(row.version);
    const result = {
        scenario: row.scenario,
        request: row.version,
        obligation: desired,
        declared: claim?.version ?? null,
        resolved: null,
        fileOffset: null,
        expected: expectedValue(desired, input),
        output: row.output ?? null,
    };
    if (row.observed === 'missing') {
        return { ...result, status: claim ? 'declared-but-missing' : 'not-provided', differences: [] };
    }
    const origin = pointAt(image, row.address);
    if (!origin || !claim || claim.address !== row.address) {
        return { ...result, resolved: origin?.version ?? null, status: 'binding-unproven', differences: [] };
    }
    const differences = Object.keys(result.expected).filter((key) => result.expected[key] !== row.output[key]);
    const status = origin.version !== desired ? 'wrong-abi' :
        differences.length ? 'output-mismatch' : row.output.status === 9 ? 'expected-denial' : 'qualified';
    return {
        ...result,
        status,
        differences,
        resolved: origin.version,
        fileOffset: origin.offset,
        sizeInFile: origin.length,
    };
}

export function diagnoseRow(row, image, input) {
    return diagnose(row, image, input);
}

function requiredBy(name) {
    return name === 'coexist' ? ['default', 'HEAT_1.0', 'HEAT_2.0'] : ['HEAT_1.0'];
}

function passed(item) {
    return item.status === 'qualified' || item.status === 'expected-denial';
}

export function decide(image, plan, capture) {
    validateObserved(capture, plan);
    need(image.sha256 === capture.image, 'integrity', '装载物身份与本次执行不符。');
    const scenarios = new Map(plan.cases.map((item) => [item.id, item]));
    const rows = capture.rows.map((row) => diagnose(row, image, scenarios.get(row.scenario)));
    const scope = requiredBy(plan.target);
    const required = rows.filter((item) => scope.includes(item.request));
    const failures = required.filter((item) => !passed(item)).map(({ scenario, request, status }) =>
        ({ scenario, request, status }));
    const evidenceGaps = scope.flatMap((request) => absent(plan.cases, request)
        .map((condition) => ({ request, condition })));
    let verdict = 'qualified';
    if (failures.some((item) => item.status !== 'not-provided')) verdict = 'rejected';
    else if (failures.length > 0) verdict = 'incompatible';
    else if (evidenceGaps.length > 0) verdict = 'insufficient';
    return {
        verdict,
        scope,
        failures,
        evidenceGaps,
        rows,
        acceptedCalls: required.filter((item) => item.status === 'qualified').length,
        controlledDenials: required.filter((item) => item.status === 'expected-denial').length,
        matrixComplete: evidenceGaps.length === 0,
    };
}


