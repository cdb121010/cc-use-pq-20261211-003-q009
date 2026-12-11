
import { readImage } from '../elf/image.mjs';
import { parseELF, fileSite } from '../elf/format.mjs';
import { need } from '../common.mjs';
import { snapshotValues } from './trace.mjs';

export const witnessSchema = 'heat-witness/1';
export const outputArea = Object.freeze({
    struct: 'sample_out',
    bytes: 12,
    fields: Object.freeze([
        Object.freeze({ name: 'reading', offset: 0, size: 4 }),
        Object.freeze({ name: 'flags', offset: 4, size: 4 }),
        Object.freeze({ name: 'scale', offset: 8, size: 4 }),
    ]),
});

/* 极简 x86-64 存储宽度识别：只覆盖本工位夹具与候选构件实际产生的 MOV 存储。 */
export function storeWidth(instrHex) {
    const bytes = Buffer.from(instrHex, 'hex');
    let cursor = 0;
    let operand16 = false;
    let rexW = false;
    while (cursor < bytes.length) {
        const opcode = bytes[cursor];
        if (opcode === 0x66) { operand16 = true; cursor += 1; continue; }
        if (opcode === 0x67 || opcode === 0xf2 || opcode === 0xf3) { cursor += 1; continue; }
        if (opcode >= 0x40 && opcode <= 0x4f) { rexW = (opcode & 0x08) !== 0; cursor += 1; continue; }
        break;
    }
    const opcode = bytes[cursor];
    if (opcode === 0x88 || opcode === 0xc6) return 1;
    if (opcode === 0x89) return rexW ? 8 : operand16 ? 2 : 4;
    if (opcode === 0xc7) return rexW ? 8 : operand16 ? 2 : 4;
    return null;
}

export function fieldAt(offset) {
    return outputArea.fields.find((field) => offset >= field.offset && offset < field.offset + field.size) ?? null;
}

/*
 * 把运行时偏移（= 减去装载基址后的 ELF 虚地址）回指到归档原件：
 * 可执行段文件偏移、所属 heat_read 版本函数体、函数内增量，
 * 并逐字节核对探针当时读到的指令字节与归档 ELF 一致。
 */
export function locateSite(bytes, runtimeOffset, instructionHex) {
    need(Number.isInteger(runtimeOffset) && runtimeOffset >= 0, 'witness', '代码位置偏移无效。');
    const image = readImage(bytes);
    const layout = parseELF(bytes);
    const instrLength = Buffer.from(instructionHex, 'hex').length;
    const fileOffset = fileSite(layout, runtimeOffset, instrLength);
    const symbol = image.exports.find((entry) =>
        runtimeOffset >= entry.address && runtimeOffset < entry.address + entry.length) ?? null;
    let bytesMatch = false;
    let archivedInstruction = null;
    let sectionName = null;
    if (fileOffset !== null) {
        archivedInstruction = bytes.subarray(fileOffset, fileOffset + instrLength).toString('hex');
        bytesMatch = archivedInstruction === instructionHex;
        const section = layout.sections.find((item) =>
            item.flags & 4 && fileOffset >= item.offset && fileOffset < item.offset + item.length);
        sectionName = section?.name ?? null;
    }
    return {
        offset: runtimeOffset,
        fileOffset,
        section: sectionName,
        instructionHex,
        archivedInstruction,
        bytesMatch,
        symbol: symbol ? {
            name: symbol.name,
            version: symbol.version,
            isDefault: symbol.isDefault,
            address: symbol.address,
            length: symbol.length,
            delta: runtimeOffset - symbol.address,
        } : null,
    };
}

function intersects(off, len, start, end) {
    return off < end && off + len > start;
}

const conclusionText = Object.freeze({
    'transient-write-proven': '拒绝调用期间确有写入：输出区字段被短暂改写后逐字段还原，末值与调用前哨兵相同；写指令可回指到具体构件的代码区。',
    'clean-confirmed': '守卫全程完整且没有任何写陷阱：拒绝调用没有触碰输出区，末值保持调用前哨兵。',
    'legal-fill-observed': '正常调用合法填入读数：守卫记录到对输出字段的写入，写后快照收敛到资格合同要求的读数。',
    'write-observed': '观察到对输出区的写入且末值与哨兵不一致，属于持续写出而非还原；以原有资格判定为准。',
    'unknown': '观测不足，无法确认输出区哪些段在调用后仍保持原样；缺口与原因已随见证归档。',
});

/*
 * 由探针原始轨迹 + 归档构件字节 + 原有资格判定，生成单次调用的运行见证文档。
 * 该函数同时被首次归档与归档后重算验证复用，结论只由证据推导。
 */
export function analyzeWitness(trace, bytes, qualification) {
    const writeEvents = trace.events.map((event) => {
        const field = fieldAt(event.off);
        const width = storeWidth(event.instr ?? '');
        const rip = event.ripOffset === null || !/^[0-9a-f]{32}$/u.test(event.instr ?? '')
            ? null : locateSite(bytes, event.ripOffset, event.instr);
        return {
            seq: event.seq,
            offset: event.off,
            field: field?.name ?? null,
            width,
            afterHex: event.after,
            afterValues: snapshotValues(event.after),
            rip: rip ? { ...rip, owner: event.owner } : { offset: null, owner: event.owner, bytesMatch: false, symbol: null },
        };
    });

    const protectionEvents = trace.protections.map((event) => {
        const caller = event.callerOffset === null || !/^[0-9a-f]{32}$/u.test(event.callerInstr ?? '')
            ? null : locateSite(bytes, event.callerOffset, event.callerInstr);
        return {
            seq: event.seq,
            offset: event.addrOff,
            length: event.len,
            prot: event.prot,
            caller: caller ? { ...caller, owner: event.owner }
                : { offset: null, owner: event.owner, bytesMatch: false, symbol: null },
        };
    });

    const initialBuffer = Buffer.from(trace.initialHex, 'hex');
    const finalBuffer = Buffer.from(trace.finalHex, 'hex');
    const unchanged = initialBuffer.equals(finalBuffer);
    const touchedFields = [...new Set(writeEvents.map((event) => event.field).filter(Boolean))];
    const touchedRanges = writeEvents.map((event) => ({
        start: event.offset,
        end: event.width === null ? event.offset + (event.field ? outputArea.fields.find((f) => f.name === event.field).size : 1)
            : event.offset + event.width,
        widthProven: event.width !== null,
    }));

    const writeSitesProven = writeEvents.length > 0
        && writeEvents.every((event) => event.rip?.bytesMatch === true
            && event.rip.symbol !== null && event.rip.owner === trace.owner);
    const protectionLift = protectionEvents.some((event) =>
        (event.prot & 2) !== 0 && intersects(event.offset, event.length, 0, outputArea.bytes));
    const mapsWritable = trace.mapPerms.length === 4 && trace.mapPerms[1] === 'w';
    const guardLost = protectionLift || mapsWritable;

    const gaps = [];
    let coverage = 'complete';
    let verdict;
    let reason;
    let restored = null;

    if (trace.truncated) {
        coverage = 'incomplete';
        verdict = 'unknown';
        reason = 'event-budget-truncated';
        gaps.push({
            start: 0, end: outputArea.bytes, segment: 'reading+flags+scale',
            reasonCode: 'trace-capacity-exhausted',
            detail: '写事件数达到单次见证上限，后续写入未记录；无法重建完整触及序列，也不能确认整段输出已还原。',
        });
    } else if (guardLost) {
        coverage = 'incomplete';
        verdict = 'unknown';
        reason = 'guard-coverage-lost';
        const lift = protectionEvents.find((event) =>
            (event.prot & 2) !== 0 && intersects(event.offset, event.length, 0, outputArea.bytes)) ?? null;
        gaps.push({
            start: 0, end: outputArea.bytes, segment: 'reading+flags+scale',
            reasonCode: 'in-call-protection-removal',
            detail: '调用期间输出页只读守卫被 mprotect 解除（调用后页权限为 ' + trace.mapPerms
                + (lift ? '，解除事件见保护事件 #' + lift.seq + ' 的调用代码区' : '')
                + '）；解除区间内的存储不产生写陷阱，不能确认这 12 字节保持哨兵原样。',
            protectionSeq: lift?.seq ?? null,
        });
    } else if (writeEvents.length === 0) {
        verdict = qualification.status === 'expected-denial' ? 'clean-confirmed' : 'no-write-observed';
        reason = 'guard-complete-zero-write-events';
    } else if (!writeSitesProven) {
        coverage = 'incomplete';
        verdict = 'unknown';
        reason = 'write-site-unproven';
        for (const event of writeEvents) {
            if (event.rip?.bytesMatch !== true || event.rip.symbol === null
                || event.rip.owner !== trace.owner) {
                gaps.push({
                    start: event.offset,
                    end: Math.min(outputArea.bytes, event.offset + (event.width ?? 4)),
                    segment: event.field ?? ('offset-' + event.offset),
                    reasonCode: 'write-owner-unresolved',
                    detail: '写陷阱已记录，但故障指令无法在归档构件中回指到唯一代码区，该段触及不能完成归属证明。',
                });
            }
        }
    } else if (qualification.status === 'qualified') {
        verdict = 'legal-fill-observed';
        reason = 'legal-call-writes-observed';
    } else if (qualification.status === 'expected-denial' && unchanged) {
        verdict = 'transient-write-proven';
        reason = 'denial-write-then-restore';
        restored = true;
    } else {
        verdict = 'write-observed';
        reason = 'write-without-restore';
        restored = false;
    }

    return {
        schema: witnessSchema,
        verdict,
        reason,
        conclusion: conclusionText[verdict] ?? conclusionText.unknown,
        coverage,
        area: outputArea,
        guard: { pageSize: 4096, armedProtection: 'PROT_READ', mapsPerms: trace.mapPerms },
        sentinel: { initialHex: trace.initialHex, finalHex: trace.finalHex, unchanged },
        truncated: trace.truncated,
        touchedFields,
        touchedRanges,
        restored,
        writeEvents,
        protectionEvents,
        gaps,
    };
}

/* 归档重算时，从见证文档的原始字段重建解析轨迹，供同一分析函数复算。 */
export function observationFromDocument(witness, owner = null) {
    need(witness?.schema === witnessSchema, 'integrity', '见证文档类型无效。');
    return {
        owner,
        initialHex: witness.sentinel.initialHex,
        finalHex: witness.sentinel.finalHex,
        mapPerms: witness.guard.mapsPerms,
        truncated: witness.truncated,
        events: witness.writeEvents.map((event) => ({
            seq: event.seq,
            off: event.offset,
            ripOffset: event.rip?.offset ?? null,
            owner: event.rip?.owner ?? null,
            instr: event.rip?.instructionHex ?? null,
            after: event.afterHex,
        })),
        protections: witness.protectionEvents.map((event) => ({
            seq: event.seq,
            addrOff: event.offset,
            len: event.length,
            prot: event.prot,
            callerOffset: event.caller?.offset ?? null,
            owner: event.caller?.owner ?? null,
            callerInstr: event.caller?.instructionHex ?? null,
        })),
    };
}
