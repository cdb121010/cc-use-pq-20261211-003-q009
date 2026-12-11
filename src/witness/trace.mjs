
import { GateError, need, int } from '../common.mjs';

/*
 * 解析 fixtures/native/witness.c 的 Tab 分隔协议。
 * 只接受本工位探针产生的严格帧；任何字段错位、数量不配对或归属不符
 * 都按 'witness' 完整性失败处理，而不是猜测补全。
 */

const int32Token = /^-?(?:0|[1-9][0-9]{0,9})$/u;
const offsetToken = /^[0-9a-f]{1,12}$/u;
const absToken = /^[0-9a-f]{16}$/u;
const permToken = /^[r-][w-][x-]p$/u;

function decimal32(value, label) {
    need(typeof value === 'string' && int32Token.test(value) && value !== '-0', 'witness',
        label + ' 不是规范整数。');
    return int(Number(value), -(2 ** 31), 2 ** 31 - 1, label, 'witness');
}

function hexExact(value, length, label) {
    need(typeof value === 'string' && new RegExp('^[0-9a-f]{' + (length * 2) + '}$', 'u').test(value),
        'witness', label + ' 不是定长小写十六进制。');
    return value;
}

function offset(value, label) {
    need(typeof value === 'string' && offsetToken.test(value), 'witness', label + ' 不是合法运行偏移。');
    return Number.parseInt(value, 16);
}

/*
 * expected：normalizeWitnessPlan 后的清单；ownerByIndex：每个调用实际
 * dlopen 的构件 realpath（与探针报告的 owner 必须一致）。
 */
export function parseWitness(text, plan, ownerByIndex) {
    need(typeof text === 'string' && text.endsWith('\n'), 'witness', '见证采集流未正常结束。');
    const lines = text.slice(0, -1).split('\n');
    const error = lines.find((line) => line.startsWith('werror\t'));
    if (error) {
        const category = error.split('\t')[1] ?? 'unknown';
        throw new GateError('witness', '原生见证工位没有完成。', { category });
    }
    need(lines[0] === 'wopen\t1\t4096', 'witness', '见证协议头不受支持。');
    const expectedCount = plan.calls.length;
    need(lines.at(-1) === 'wclose\t' + expectedCount, 'witness',
        '见证打开、调用与关闭数量无法配对。');

    const traces = [];
    let cursor = 1;
    for (let index = 0; index < expectedCount; index++) {
        const call = plan.calls[index];
        const header = lines[cursor++];
        need(typeof header === 'string' && header.startsWith('wcall\t'), 'witness',
            '缺少第 ' + (index + 1) + ' 个调用的 wcall 帧。');
        const h = header.split('\t');
        need(h.length === 16, 'witness', 'wcall 帧字段数不正确。', { got: h.length });
        const [, rawIndex, callId, version, bindOff, owner, returned, reading, flags, scale,
            initialHex, finalHex, mapPerms, eventCountText, truncatedText, protectCountText] = h;
        need(Number(rawIndex) === index, 'witness', '见证调用序号错位。', { index, rawIndex });
        need(callId === call.id, 'witness', '见证调用标识与清单未对齐。',
            { index, expected: call.id, received: callId });
        need(version === call.version, 'witness', '见证入口版本与清单未对齐。', { callId });
        need(owner === ownerByIndex[index] && !owner.includes('\t'), 'witness',
            '见证应答没有匹配到本次装载的构件路径。', { callId, owner });
        const bindOffset = offset(bindOff, '绑定偏移');
        int(bindOffset, 0, 2 ** 48 - 1, '代码位置', 'witness');
        const returnStatus = decimal32(returned, '返回值');
        const output = {
            reading: decimal32(reading, '读数'),
            flags: decimal32(flags, '状态位'),
            scale: decimal32(scale, '比例'),
        };
        hexExact(initialHex, 12, '调用前输出快照');
        hexExact(finalHex, 12, '调用后输出快照');
        need(permToken.test(mapPerms), 'witness', '输出页权限帧无法解析。', { mapPerms });
        const eventCount = int(Number(eventCountText), 0, 64, '写事件数', 'witness');
        need(truncatedText === '0' || truncatedText === '1', 'witness', '截断标志非法。');
        const protectCount = int(Number(protectCountText), 0, 16, '保护事件数', 'witness');

        const events = [];
        for (let seq = 1; seq <= eventCount; seq++) {
            const line = lines[cursor++];
            need(typeof line === 'string' && line.startsWith('wevent\t'), 'witness',
                '缺少 wevent 帧。', { callId, seq });
            const e = line.split('\t');
            need(e.length === 9, 'witness', 'wevent 帧字段数不正确。', { callId, seq });
            const [, eIndex, eSeq, eOff, ripAbs, ripOff, eOwner, instrHex, afterHex] = e;
            need(Number(eIndex) === index && Number(eSeq) === seq, 'witness',
                '写事件序号不连续或跨调用串位。', { callId, seq });
            need(absToken.test(ripAbs), 'witness', '写事件绝对 RIP 非法。');
            const off = int(Number(eOff), 0, 4095, '输出页内偏移', 'witness');
            let ripOffset = null;
            if (ripOff !== '-') {
                ripOffset = offset(ripOff, '故障指令偏移');
                int(ripOffset, 0, 2 ** 48 - 1, '故障指令位置', 'witness');
            }
            need(eOwner === '-' || eOwner === owner, 'witness',
                '写事件的构件归属与调用构件不一致。', { callId, seq, eOwner });
            hexExact(instrHex, 16, '故障指令字节');
            hexExact(afterHex, 12, '写后输出快照');
            events.push({
                seq, off, ripOffset, owner: eOwner === '-' ? null : eOwner,
                instr: instrHex, after: afterHex,
            });
        }

        const protections = [];
        for (let seq = 1; seq <= protectCount; seq++) {
            const line = lines[cursor++];
            need(typeof line === 'string' && line.startsWith('mevent\t'), 'witness',
                '缺少 mevent 帧。', { callId, seq });
            const m = line.split('\t');
            need(m.length === 10, 'witness', 'mevent 帧字段数不正确。', { callId, seq });
            const [, mIndex, mSeq, addrOff, lenText, protText, callerAbs, callerOff, mOwner, callerInstr] = m;
            need(Number(mIndex) === index && Number(mSeq) === seq, 'witness',
                '保护事件序号不连续或跨调用串位。', { callId, seq });
            const addrOffset = offset(addrOff, '保护地址偏移');
            int(addrOffset, 0, 4095, '保护页内偏移', 'witness');
            const length = int(Number(lenText), 1, 4096 * 64, '保护长度', 'witness');
            const prot = int(Number(protText), 0, 7, '保护位', 'witness');
            need(absToken.test(callerAbs), 'witness', '保护调用者绝对地址非法。');
            let callerOffset = null;
            if (callerOff !== '-') {
                callerOffset = offset(callerOff, '保护调用者偏移');
                int(callerOffset, 0, 2 ** 48 - 1, '保护调用位置', 'witness');
            }
            need(mOwner === '-' || mOwner === owner, 'witness',
                '保护事件的构件归属与调用构件不一致。', { callId, seq, mOwner });
            hexExact(callerInstr, 16, '保护调用点指令字节');
            protections.push({
                seq, addrOff: addrOffset, len: length, prot,
                callerOffset, owner: mOwner === '-' ? null : mOwner,
                callerInstr: callerInstr,
            });
        }

        traces.push({
            index, callId, version, owner, bindOffset,
            returnStatus, output, initialHex, finalHex, mapPerms,
            truncated: truncatedText === '1', events, protections,
        });
    }
    need(cursor === lines.length - 1 && lines[cursor] === 'wclose\t' + expectedCount,
        'witness', '见证流存在未配对的多余帧。');
    return traces;
}

export function hexToInt32(hex) {
    const value = Buffer.from(hex, 'hex').readInt32LE(0);
    return value;
}

export function snapshotValues(hex) {
    const buffer = Buffer.from(hex, 'hex');
    return {
        reading: buffer.readInt32LE(0),
        flags: buffer.readInt32LE(4),
        scale: buffer.readInt32LE(8),
    };
}
