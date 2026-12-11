
import { compare } from './matrix.mjs';
import { explainDifference, snippet } from '../elf/evidence.mjs';
import { need, int } from '../common.mjs';

export async function inspectOutcome(ledger, id, scenario, version, preview) {
    const { receipt, bytes } = await ledger.read(id);
    const row = receipt.decision.rows.find((item) => item.scenario === scenario && item.request === version);
    need(row, 'not-found', '未找到对应工况和入口的执行。');
    const program = row.fileOffset === null ? null : snippet(bytes, receipt.image.sha256, row, preview);
    return { id: receipt.id, verdict: receipt.decision.verdict, row, program };
}

function findRow(receipt, key) {
    return receipt.decision.rows.find((item) => item.scenario + '/' + item.request === key);
}

export async function locate(ledger, leftId, rightId, sample) {
    const left = await ledger.read(leftId);
    const right = await ledger.read(rightId);
    const result = compare(left.receipt, right.receipt);
    if (!result.comparable) return { ...result, inspection: null };
    const key = sample ?? result.result.first?.key;
    if (!key) return { ...result, inspection: null };
    const a = findRow(left.receipt, key);
    const b = findRow(right.receipt, key);
    need(a && b, 'not-found', '两侧都有执行时才能定位该入口。');
    return {
        left: result.left, right: result.right, comparable: true,
        inspection: {
            key, leftStatus: a.status, rightStatus: b.status,
            leftOutput: a.output, rightOutput: b.output,
            code: explainDifference(left.bytes, right.bytes, a, b),
        },
    };
}

export function outcomeIndex(receipt, limit = 15) {
    int(limit, 1, 50, '优先复核范围');
    const failures = receipt.decision.rows
        .filter((item) => receipt.decision.scope.includes(item.request)
            && !['qualified', 'expected-denial'].includes(item.status));
    const byRequest = new Map();
    for (const row of failures) {
        let group = byRequest.get(row.request);
        if (!group) {
            group = { request: row.request, outcomes: {}, scenarios: [] };
            byRequest.set(row.request, group);
        }
        group.outcomes[row.status] = (group.outcomes[row.status] ?? 0) + 1;
        if (group.scenarios.length < limit) group.scenarios.push(row.scenario);
    }
    return {
        id: receipt.id, verdict: receipt.decision.verdict,
        missingCoverage: receipt.decision.evidenceGaps,
        requiredCalls: receipt.decision.rows.filter((item) => receipt.decision.scope.includes(item.request)).length,
        groups: [...byRequest.values()],
    };
}

