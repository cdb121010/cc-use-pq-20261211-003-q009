
import { readPlan } from '../probe/inputs.mjs';
import { captureRun, available } from '../probe/session.mjs';
import { attest, summary } from '../archive/contract.mjs';
import { matrix, compare } from './matrix.mjs';
import { canonical, need } from '../common.mjs';
import { snippet } from '../elf/evidence.mjs';

export async function runOne(ledger, name, plan, settings = {}) {
    const { bytes, capture } = await captureRun({ name, plan, ...settings });
    const receipt = attest({ name, plan, bytes, capture });
    const { reusedBytes, reusedReceipt } = await ledger.put(receipt, bytes);
    return { receipt, reusedBytes, reusedReceipt };
}

export async function runFile(ledger, name, file, settings) {
    const plan = await readPlan(file);
    const result = await runOne(ledger, name, plan, settings);
    return {
        ...summary(result.receipt),
        reusedBytes: result.reusedBytes,
        reusedReceipt: result.reusedReceipt,
    };
}

export async function runMatrix(ledger, names, file, settings) {
    need(names.length >= 2 && names.length <= available().length && new Set(names).size === names.length
        && names.every((name) => available().includes(name)), 'input', '需要互不重复的已知构件组合。');
    const plan = await readPlan(file);
    const entries = [];
    for (const name of names) {
        const { receipt } = await runOne(ledger, name, plan, settings);
        entries.push(receipt);
    }
    return matrix(entries);
}

export async function replay(ledger, id, settings) {
    const { receipt: before } = await ledger.read(id);
    const { bytes, capture } = await captureRun({ name: before.name, plan: before.plan, ...settings });
    const after = attest({ name: before.name, plan: before.plan, bytes, capture });
    need(before.image.sha256 === after.image.sha256, 'source-changed', '当前样本与归档原件不同。');
    need(canonical(before.capture.runtime) === canonical(after.capture.runtime), 'probe-changed',
        '当前探针与归档版本不同。');
    return { exact: before.id === after.id, rerun: summary(after), comparison: compare(before, after) };
}

export function inspect(receipt, { scenario, request }, bytes) {
    if (!scenario && !request) return receipt;
    const rows = receipt.decision.rows.filter((item) => (!scenario || item.scenario === scenario)
        && (!request || item.request === request));
    need(rows.length > 0, 'not-found', '没有相应的已执行条目。');
    return {
        id: receipt.id,
        image: receipt.image.sha256,
        rows: rows.map((row) => ({
            ...row,
            machineBytes: row.fileOffset === null ? null :
                snippet(bytes, receipt.image.sha256, row).bytes,
        })),
    };
}


