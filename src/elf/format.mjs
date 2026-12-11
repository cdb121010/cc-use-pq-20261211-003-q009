
import { need, int } from '../common.mjs';

const maxSections = 256;
const sectionBytes = 64;
const programBytes = 56;
export const elfMax = 512 * 1024;
export const kind = Object.freeze({
    strtab: 3, note: 7, dynsym: 11, dynamic: 6,
    versym: 0x6fffffff, verdef: 0x6ffffffd,
});

export function range(buffer, start, size, label) {
    int(start, 0, buffer.length, label + ' 起点', 'elf');
    int(size, 0, buffer.length - start, label + ' 长度', 'elf');
    return buffer.subarray(start, start + size);
}

export function small64(buffer, offset, label) {
    range(buffer, offset, 8, label);
    const n = buffer.readBigUInt64LE(offset);
    need(n <= BigInt(Number.MAX_SAFE_INTEGER), 'elf', label + ' 超过精确整数范围。');
    return Number(n);
}

export function cstr(bytes, offset, label) {
    int(offset, 0, bytes.length - 1, label + ' 位置', 'elf');
    const end = bytes.indexOf(0, offset);
    need(end >= offset && end - offset <= 255, 'elf', label + ' 缺少短字符串终止符。');
    try {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(offset, end));
    } catch {
        need(false, 'elf', label + ' 不是有效 UTF-8。');
    }
}

function readProgram(buffer, at) {
    const type = buffer.readUInt32LE(at);
    const flags = buffer.readUInt32LE(at + 4);
    const offset = small64(buffer, at + 8, '段文件坐标');
    const address = small64(buffer, at + 16, '段运行坐标');
    const fileSize = small64(buffer, at + 32, '段文件长度');
    const memorySize = small64(buffer, at + 40, '段映射长度');
    range(buffer, offset, fileSize, '程序段');
    need(type !== 1 || fileSize <= memorySize, 'elf', '装载段文件长度大于映射长度。');
    return { type, flags, offset, address, fileSize, memorySize };
}

function readSection(buffer, at, index) {
    const type = buffer.readUInt32LE(at + 4);
    const offset = small64(buffer, at + 24, '节文件位置');
    const length = small64(buffer, at + 32, '节文件长度');
    return {
        index,
        labelIndex: buffer.readUInt32LE(at),
        type,
        flags: small64(buffer, at + 8, '节属性'),
        address: small64(buffer, at + 16, '节运行位置'),
        offset,
        length,
        link: buffer.readUInt32LE(at + 40),
        info: buffer.readUInt32LE(at + 44),
        entrySize: small64(buffer, at + 56, '节表项长度'),
        data: type === 8 ? Buffer.alloc(0) : range(buffer, offset, length, 'ELF 节'),
    };
}

export function parseELF(buffer) {
    need(Buffer.isBuffer(buffer) && buffer.length >= 64 && buffer.length <= elfMax
        && buffer.subarray(0, 4).equals(Buffer.from([127, 69, 76, 70])),
    'elf', '输入不符合 ELF 文件大小或标志。');
    need(buffer[4] === 2 && buffer[5] === 1 && buffer[6] === 1
        && buffer.readUInt16LE(16) === 3 && buffer.readUInt16LE(18) === 62
        && buffer.readUInt32LE(20) === 1 && buffer.readUInt16LE(52) === 64,
    'elf', '换版台仅支持 Linux x86-64 小端 ELF64 共享库。');

    const programOffset = small64(buffer, 32, '程序表位置');
    const sectionOffset = small64(buffer, 40, '节表位置');
    const programCount = int(buffer.readUInt16LE(56), 1, 64, '程序段数量', 'elf');
    const sectionCount = int(buffer.readUInt16LE(60), 1, maxSections, '节数量', 'elf');
    const sectionLabels = int(buffer.readUInt16LE(62), 1, sectionCount - 1, '节名称表', 'elf');
    need(buffer.readUInt16LE(54) === programBytes && buffer.readUInt16LE(58) === sectionBytes,
        'elf', '表项大小不匹配。');
    range(buffer, programOffset, programCount * programBytes, '程序表');
    range(buffer, sectionOffset, sectionCount * sectionBytes, '节表');

    const regions = Array.from({ length: programCount }, (_, index) =>
        readProgram(buffer, programOffset + index * programBytes));
    const sections = Array.from({ length: sectionCount }, (_, index) =>
        readSection(buffer, sectionOffset + index * sectionBytes, index));
    const nameTable = sections[sectionLabels];
    need(nameTable.type === kind.strtab, 'elf', '节名称表不是字符串表。');
    for (const section of sections) {
        section.name = cstr(nameTable.data, section.labelIndex, '节名称');
    }
    need(regions.some(({ type, flags }) => type === 1 && (flags & 1) !== 0),
        'elf', '共享物没有可执行装载段。');
    return { sections, regions, buffer };
}

export function single(layout, type, required = true) {
    const found = layout.sections.filter((item) => item.type === type);
    need(found.length === 1 || (!required && found.length === 0), 'elf',
        '节类型重复或缺失。', { type, count: found.length });
    return found[0];
}

export function linked(layout, section, type) {
    const candidate = layout.sections[section.link];
    need(candidate?.type === type, 'elf', '节链接指向非预期目标。', { section: section.name });
    return candidate;
}

export function fileSite(layout, address, length) {
    const eligible = layout.regions.filter((region) => region.type === 1 && (region.flags & 1) !== 0
        && address >= region.address
        && address - region.address <= region.fileSize
        && length <= region.fileSize - (address - region.address));
    if (eligible.length !== 1 || !length) return null;
    const region = eligible[0];
    return region.offset + address - region.address;
}

