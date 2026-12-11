
import { canonical, need, fingerprint, isDigest } from '../common.mjs';

function reference(row) {
    return {
        status: row.status,
        resolved: row.resolved,
        output: row.output,
        fileOffset: row.fileOffset,
    };
}

function identities(rows) {
    const map = new Map();
    for (const row of rows) {
        const key = row.scenario + '/' + row.request;
        need(!map.has(key), 'integrity', '存在重复的工况和接口。', { key });
        map.set(key, row);
    }
    return map;
}

export function compare(left, right) {
    const inputMatches = left.planFingerprint === right.planFingerprint;
    const sameProbe = canonical(left.capture.runtime) === canonical(right.capture.runtime);
    const imageChanges = left.image.sha256 !== right.image.sha256;
    const metadata = {
        left: { id: left.id, name: left.name, verdict: left.decision.verdict },
        right: { id: right.id, name: right.name, verdict: right.decision.verdict },
        imageChanges,
    };
    if (!inputMatches || !sameProbe) {
        return {
            ...metadata, comparable: false,
            excluded: [...(!inputMatches ? ['input'] : []), ...(!sameProbe ? ['probe'] : [])],
            result: null,
        };
    }

    const selected = new Set(left.decision.scope);
    const after = identities(right.decision.rows);
    const differences = [];
    const unresolved = [];
    let shared = 0;
    for (const row of left.decision.rows) {
        if (!selected.has(row.request)) continue;
        const key = row.scenario + '/' + row.request;
        const paired = after.get(key);
        need(paired, 'integrity', '两侧同工况没有独立来件。', { key });
        const before = reference(row);
        const next = reference(paired);
        const behavior = before.status !== next.status
            || before.resolved !== next.resolved
            || canonical(before.output) !== canonical(next.output);
        if (row.status === 'binding-unproven' || paired.status === 'binding-unproven') {
            unresolved.push(key);
        } else {
            shared += 1;
        }
        const location = before.fileOffset !== next.fileOffset;
        if (behavior || location) differences.push({ key, behavior, location, before, after: next });
    }
    const first = differences.find((item) => item.behavior) ?? null;
    return {
        ...metadata, comparable: true, excluded: [],
        result: {
            first,
            behaviorChanges: differences.filter((item) => item.behavior).length,
            locationChanges: differences.filter((item) => item.location).length,
            differences,
            unresolved,
            shared,
            approvedBoth: left.decision.verdict === 'qualified' && right.decision.verdict === 'qualified',
        },
    };
}

export function matrix(receipts) {
    need(Array.isArray(receipts) && receipts.length >= 2 && receipts.length <= 3, 'input',
        '矩阵需要两至三个已测构件。');
    const names = new Set(receipts.map(({ name }) => name));
    need(names.size === receipts.length && receipts.every(({ id }) => isDigest(id)), 'integrity',
        '矩阵候选重复或缺少有效的试验编号。');
    const observations = receipts.map(({ id, name, decision, image }) => ({
        id, name, verdict: decision.verdict, buildId: image.buildId, missing: decision.evidenceGaps.length,
    }));
    const pairs = [];
    for (let left = 0; left < receipts.length; left++) {
        for (let right = left + 1; right < receipts.length; right++) {
            pairs.push(compare(receipts[left], receipts[right]));
        }
    }
    return {
        matrixId: fingerprint(receipts.map(({ id }) => id)),
        observations,
        pairs,
        qualified: observations.filter((item) => item.verdict === 'qualified').map((item) => item.name),
    };
}

