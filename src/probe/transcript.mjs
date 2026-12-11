
import { normalize, requests } from './inputs.mjs';
import { need, int, record, isDigest } from '../common.mjs';

const categories = new Set(['argument', 'no-owner', 'owner-path', 'owner-format', 'open', 'input', 'version', 'record', 'close']);
const integerToken = /^-?(?:0|[1-9][0-9]{0,9})$/u;

function decimal(value, label) {
    need(typeof value === 'string' && integerToken.test(value) && value !== '-0', 'probe',
        label + ' 不是规范整数。');
    return int(Number(value), -(2 ** 31), 2 ** 31 - 1, label, 'probe');
}

export function parseProbe(text, expected, owner) {
    need(typeof text === 'string' && text.endsWith('\n'), 'probe', '采集流未正常结束。');
    const parts = text.slice(0, -1).split('\n');
    const error = parts.find((part) => part.startsWith('error\t'));
    if (error) {
        const tag = error.split('\t')[1];
        need(categories.has(tag), 'probe', '未知采集失败类型。');
        need(false, 'probe', '原生工位没有完成。', { category: tag });
    }
    need(parts[0] === 'opened' && parts.length === expected.length + 2
        && parts.at(-1) === 'closed\t' + expected.length,
    'probe', '打开、关闭和来件数量无法配对。');
    return expected.map(({ scenario, version }, index) => {
        const [type, received, rawOffset, actualOwner, status, reading, flags, scale, extra] = parts[index + 1].split('\t');
        need(received === version, 'probe', '运行态应答与请求顺序不符。', { scenario, version });
        if (type === 'missing') {
            need(rawOffset === undefined, 'probe', '未解析入口不应存在输出。');
            return { scenario, version, observed: 'missing' };
        }
        need(type === 'sample' && extra === undefined && actualOwner === owner
            && typeof rawOffset === 'string' && /^[0-9a-f]{1,12}$/u.test(rawOffset),
        'probe', '应答没有匹配到实际装载库或合法偏移。', { scenario, version });
        const address = Number.parseInt(rawOffset, 16);
        return {
            scenario, version, observed: 'bound', address,
            output: {
                status: decimal(status, '返回值'),
                reading: decimal(reading, '读数'),
                flags: decimal(flags, '状态位'),
                scale: decimal(scale, '比例'),
            },
        };
    });
}

export function validateObserved(capture, plan) {
    record(capture, ['runtime', 'rows', 'image'], '运行证物', 'integrity');
    record(capture.runtime, ['platform', 'arch', 'probe'], '运行环境', 'integrity');
    need(capture.runtime.platform === 'linux' && capture.runtime.arch === 'x64'
        && isDigest(capture.runtime.probe) && isDigest(capture.image),
    'integrity', '执行环境或二进制身份不符合契约。');
    const expected = requests(normalize(plan));
    need(Array.isArray(capture.rows) && capture.rows.length === expected.length, 'integrity', '运行条数不符合计划。');
    for (const [index, row] of capture.rows.entries()) {
        const { scenario, version } = expected[index];
        need(row && row.scenario === scenario && row.version === version, 'integrity',
            '运行物证与原始工况未对齐。', { index });
        if (row.observed === 'missing') {
            record(row, ['scenario', 'version', 'observed'], '未装载结果', 'integrity');
            continue;
        }
        record(row, ['scenario', 'version', 'observed', 'address', 'output'], '运行行', 'integrity');
        need(row.observed === 'bound', 'integrity', '运行绑定状态无效。');
        int(row.address, 0, 2 ** 48 - 1, '代码位置', 'integrity');
        const names = ['status', 'reading', 'flags', 'scale'];
        record(row.output, names, 'ABI 输出', 'integrity');
        for (const key of names) int(row.output[key], -(2 ** 31), 2 ** 31 - 1, key, 'integrity');
    }
}

