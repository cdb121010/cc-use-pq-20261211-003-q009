
import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join } from 'node:path';
import { GateError, need, int, record, token } from '../common.mjs';
import { buildDirectory } from '../probe/session.mjs';

/* 运行见证只选择随本工位构建的构件；与经典 run 的三件套白名单相互独立。 */
export const witnessArtifacts = Object.freeze(
    ['drill-restore', 'drill-blind', 'candidate', 'legacy', 'drift']);
export const witnessVersions = Object.freeze(['default', 'HEAT_1.0', 'HEAT_2.0']);
export const witnessCallLimit = 8;
/* 单次调用的运行见证（witness 文档的规范序列化）硬上限。 */
export const witnessCallBudget = 16 * 1024;
export const witnessPlanMax = 32 * 1024;

export function witnessArtifactFile(name, build = buildDirectory()) {
    need(witnessArtifacts.includes(name), 'input',
        '运行见证只可选择由本工位构建的见证构件。', { name, allowed: [...witnessArtifacts] });
    return join(build, name + '.so');
}

export function normalizeWitnessPlan(raw) {
    record(raw, ['schema', 'name', 'calls'], '运行见证清单');
    need(raw.schema === 1, 'input', '未知运行见证清单版本。');
    const name = token(raw.name, '运行见证清单名');
    need(Array.isArray(raw.calls), 'input', '运行见证需要调用序列。');
    int(raw.calls.length, 1, witnessCallLimit, '见证调用数');
    const used = new Set();
    const calls = Array.from(raw.calls, (item) => {
        record(item, ['id', 'artifact', 'version', 'count', 'spread', 'gain'], '见证调用');
        const id = token(item.id, '见证调用标识');
        need(!used.has(id), 'input', '见证调用标识须唯一。', { id });
        used.add(id);
        need(witnessArtifacts.includes(item.artifact), 'input', '未知见证构件。',
            { id, artifact: item.artifact });
        need(witnessVersions.includes(item.version), 'input', '未知见证入口版本。', { id });
        return {
            id,
            artifact: item.artifact,
            version: item.version,
            count: int(item.count, 0, 4500, '计数'),
            spread: int(item.spread, 0, 50, '扩散系数'),
            gain: int(item.gain, 50, 150, '标定档'),
        };
    });
    return { schema: 1, name, calls };
}

export async function readWitnessPlan(path) {
    const fd = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try {
        const info = await fd.stat();
        need(info.isFile() && info.size <= witnessPlanMax, 'input', '只读取限长运行见证清单。');
        const bytes = Buffer.alloc(info.size + 1);
        let count = 0;
        while (count < bytes.length) {
            const call = await fd.read(bytes, count, bytes.length - count, count);
            if (!call.bytesRead) break;
            count += call.bytesRead;
        }
        need(count === info.size, 'input', '见证清单读取过程中长度改变。');
        let parsed;
        try {
            parsed = JSON.parse(bytes.subarray(0, count).toString('utf8'));
        } catch {
            throw new GateError('input', '运行见证清单不是 JSON。');
        }
        return normalizeWitnessPlan(parsed);
    } finally {
        await fd.close();
    }
}

/* 见证探针 stdin 的 Tab 分隔来件：绝对路径、调用标识、版本与三个工况整数。 */
export function witnessWire(plan, resolvedPath) {
    return plan.calls.map((call, index) =>
        [resolvedPath(index, call.artifact), call.id, call.version,
            call.count, call.spread, call.gain].join('\t')).join('\n') + '\n';
}
