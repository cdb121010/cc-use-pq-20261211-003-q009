
import { open } from 'node:fs/promises';
import { constants } from 'node:fs';
import { parseELF, range, small64, cstr, single, linked, kind, fileSite, elfMax } from './format.mjs';
import { buildIdentity, symbolVersions } from './versions.mjs';
import { need, sha, int } from '../common.mjs';

const symbolBytes = 24;
export const meteringSymbol = 'heat_read';
export const abiNames = Object.freeze(['HEAT_1.0', 'HEAT_2.0']);

function dynamicStrings(layout) {
    const section = single(layout, kind.dynamic);
    const strings = linked(layout, section, kind.strtab).data;
    need(section.entrySize === 16 && section.length % 16 === 0, 'elf', '动态节项长度不合法。');
    let soname = null;
    const dependencies = [];
    let ended = false;
    for (let cursor = 0; cursor < section.length; cursor += 16) {
        const tag = small64(section.data, cursor, '动态项类型');
        if (tag === 0) {
            ended = true;
            break;
        }
        if (tag !== 1 && tag !== 14) continue;
        const value = cstr(strings, small64(section.data, cursor + 8, '动态项字符串'), '动态链接名');
        if (tag === 1) dependencies.push(value);
        else {
            need(soname === null, 'elf', '库名称有多重定义。');
            soname = value;
        }
    }
    need(ended, 'elf', '动态表未结束。');
    return { soname, dependencies };
}

function collectExports(layout) {
    const symbols = single(layout, kind.dynsym);
    const names = linked(layout, symbols, kind.strtab).data;
    need(symbols.entrySize === symbolBytes && symbols.length % symbolBytes === 0, 'elf', '动态符号节长度异常。');
    const count = int(symbols.length / symbolBytes, 1, 4096, '动态符号项数', 'elf');
    const versions = symbolVersions(layout, symbols, count);
    const exports = [];
    for (let index = 0; index < count; index++) {
        const entry = range(symbols.data, index * symbolBytes, symbolBytes, '动态符号');
        const flags = entry[4];
        const sectionIndex = entry.readUInt16LE(6);
        const name = cstr(names, entry.readUInt32LE(0), '动态符号名称');
        if (name !== meteringSymbol || sectionIndex === 0) continue;
        const binding = flags >> 4;
        const type = flags & 15;
        const visibility = entry[5] & 3;
        const address = small64(entry, 8, '符号相对地址');
        const length = small64(entry, 16, '符号范围');
        const offset = fileSite(layout, address, length);
        const { version, isDefault } = versions[index];
        need(type === 2 && (binding === 1 || binding === 2) && (visibility === 0 || visibility === 3)
            && offset !== null && abiNames.includes(version) && sectionIndex < layout.sections.length,
        'elf', '计量入口的版本、属性或范围不允许。', { index, name });
        exports.push({ index, name, address, offset, length, version, isDefault });
    }
    need(new Set(exports.map(({ version }) => version)).size === exports.length
        && exports.filter(({ isDefault }) => isDefault).length <= 1, 'elf', '计量符号存在多个候选。');
    return exports;
}

export function readImage(bytes) {
    const layout = parseELF(bytes);
    const { soname, dependencies } = dynamicStrings(layout);
    return {
        sha256: sha(bytes),
        buildId: buildIdentity(layout),
        fileBytes: bytes.length,
        soname,
        dependencies,
        exports: collectExports(layout),
    };
}

export async function imageBytes(path) {
    const handle = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0) | (constants.O_NOFOLLOW ?? 0));
    try {
        const entry = await handle.stat();
        need(entry.isFile() && entry.size <= elfMax, 'elf', '构件须为限长普通文件。');
        const data = Buffer.alloc(entry.size + 1);
        let cursor = 0;
        while (cursor < data.length) {
            const { bytesRead } = await handle.read(data, cursor, data.length - cursor, cursor);
            if (!bytesRead) break;
            cursor += bytesRead;
        }
        need(cursor === entry.size, 'elf', '读取构件时长度发生变化。');
        return data.subarray(0, cursor);
    } finally {
        await handle.close();
    }
}
export async function loadImage(path) {
    return readImage(await imageBytes(path));
}

export function declared(image, request) {
    return image.exports.find((symbol) =>
        request === 'default' ? symbol.isDefault : symbol.version === request) ?? null;
}

export function pointAt(image, address) {
    const entries = image.exports.filter((symbol) => symbol.address === address);
    return entries.length === 1 ? entries[0] : null;
}

