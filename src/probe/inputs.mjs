
import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { int, need, parseJSON, record, token } from '../common.mjs';
import { abiNames } from '../elf/image.mjs';

export const requestNames = Object.freeze(['default', ...abiNames]);
export const maxCases = 32;
export const maxInput = 16 * 1024;

export function normalize(raw) {
    record(raw, ['schema', 'name', 'target', 'cases'], '工况清单');
    need(raw.schema === 1, 'input', '未知工况版本。');
    const name = token(raw.name, '工况清单名');
    const target = token(raw.target, '放行方式');
    need(target === 'coexist' || target === 'legacy-only', 'input', '无需或未知放行合同。');
    need(Array.isArray(raw.cases), 'input', '工况放行需要样本向量。');
    int(raw.cases.length, 1, maxCases, '合成工况数');
    const used = new Set();
    const cases = Array.from(raw.cases, (item) => {
        record(item, ['id', 'count', 'spread', 'gain'], '工况');
        const id = token(item.id, '工况名');
        need(!used.has(id), 'input', '试验名须唯一。', { id });
        used.add(id);
        return {
            id,
            count: int(item.count, 0, 4500, '计数'),
            spread: int(item.spread, 0, 50, '扩散系数'),
            gain: int(item.gain, 50, 150, '标定档'),
        };
    });
    return { schema: 1, name, target, cases };
}

export async function readPlan(path) {
    const fd = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try {
        const info = await fd.stat();
        need(info.isFile() && info.size <= maxInput, 'input', '只读取限长本地工况文件。');
        const bytes = Buffer.alloc(info.size + 1);
        let count = 0;
        while (count < bytes.length) {
            const call = await fd.read(bytes, count, bytes.length - count, count);
            if (!call.bytesRead) break;
            count += call.bytesRead;
        }
        need(count === info.size, 'input', '读取过程中工况文件长度改变。');
        return normalize(parseJSON(bytes.subarray(0, count).toString('utf8'), '工况'));
    } finally {
        await fd.close();
    }
}

export function requests(plan) {
    return plan.cases.flatMap((scenario) => requestNames.map((version) => ({
        scenario: scenario.id,
        version,
        input: { count: scenario.count, spread: scenario.spread, gain: scenario.gain },
    })));
}

export function wireSpec(expected) {
    return expected.map(({ version, input }) =>
        [version, input.count, input.spread, input.gain].join(' ')).join('\n') + '\n';
}

