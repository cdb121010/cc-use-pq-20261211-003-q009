
import { need, fingerprint } from '../common.mjs';
import { normalize, maxCases } from '../probe/inputs.mjs';

const requirements = Object.freeze({
    'HEAT_1.0': Object.freeze(['nonzero', 'zero']),
    'HEAT_2.0': Object.freeze(['nonzero', 'zero', 'upper-bound', 'denial', 'amplified']),
});

const boundaries = [
    {
        condition: 'zero',
        witness: { count: 0, spread: 12, gain: 100 },
        matches: ({ count, spread }) => count * spread === 0,
    },
    {
        condition: 'nonzero',
        witness: { count: 55, spread: 3, gain: 100 },
        matches: ({ count, spread }) => count > 0 && count <= 4000 && spread > 0,
    },
    {
        condition: 'upper-bound',
        witness: { count: 4000, spread: 8, gain: 100 },
        matches: ({ count, spread }) => count === 4000 && spread > 0,
    },
    {
        condition: 'denial',
        witness: { count: 4001, spread: 8, gain: 100 },
        matches: ({ count }) => count > 4000,
    },
    {
        condition: 'amplified',
        witness: { count: 511, spread: 7, gain: 125 },
        matches: ({ count, spread, gain }) => count * spread >= 50 && count <= 4000 && gain >= 120,
    },
];

export function absent(cases, version) {
    const required = requirements[version === 'default' ? 'HEAT_2.0' : version];
    need(required, 'input', '未知覆盖范围。');
    return required.filter((condition) =>
        !cases.some(boundaries.find((item) => item.condition === condition).matches));
}

function caseNumber(names, proposed) {
    if (!names.has(proposed)) return proposed;
    for (let index = 2; index <= maxCases + 1; index++) {
        const id = proposed + '-' + index;
        if (!names.has(id)) return id;
    }
    need(false, 'input', '没有可用于新工况的独立标识。');
}

function scopeOf(target) {
    return target === 'coexist' ? ['default', 'HEAT_1.0', 'HEAT_2.0'] : ['HEAT_1.0'];
}

function missing(plan) {
    return scopeOf(plan.target).flatMap((request) =>
        absent(plan.cases, request).map((condition) => ({ request, condition })));
}

export function planCoverage(receipt) {
    const original = normalize(receipt.plan);
    const pending = missing(original);
    const next = structuredClone(original);
    const added = [];
    const names = new Set(original.cases.map(({ id }) => id));
    for (const { condition, witness } of boundaries) {
        if (!missing(next).some((item) => item.condition === condition)) continue;
        if (next.cases.length === maxCases) break;
        const id = caseNumber(names, 'coverage-' + condition);
        names.add(id);
        const before = missing(next);
        next.cases.push({ id, ...witness });
        const after = missing(next);
        const still = new Set(after.map((item) => item.request + '/' + item.condition));
        added.push({
            scenario: id,
            predictedCoverage: before.filter((item) => !still.has(item.request + '/' + item.condition)),
        });
    }
    const remaining = missing(next);
    const hasFailures = receipt.decision.failures.length > 0;
    let state = 'complete';
    if (hasFailures) state = 'resolve-observed-failures';
    else if (remaining.length > 0) state = 'budget-limited';
    else if (added.length > 0) state = 'rerun-proposal';
    return {
        source: receipt.id,
        state,
        pending,
        newScenarios: added,
        remaining,
        candidatePlan: added.length ? normalize(next) : null,
        planDigest: added.length ? fingerprint(next) : null,
        previousFailures: receipt.decision.failures,
    };
}

