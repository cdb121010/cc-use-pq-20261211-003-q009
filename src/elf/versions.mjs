
import { need, int } from '../common.mjs';
import { cstr, kind, linked, range, single } from './format.mjs';

function definition(section, strings, pointer) {
    const header = range(section.data, pointer, 20, '版本定义');
    need(header.readUInt16LE(0) === 1, 'elf', 'GNU 版本定义使用未知布局。');
    const index = header.readUInt16LE(4) & 0x7fff;
    const count = int(header.readUInt16LE(6), 1, 32, '版本父链长度', 'elf');
    const offset = header.readUInt32LE(12);
    const following = header.readUInt32LE(16);
    need(offset >= 20 && (following === 0 || following >= 28), 'elf',
        'GNU 版本定义内的相对链接位置不合法。');
    const end = following ? pointer + following : section.data.length;
    range(section.data, pointer, end - pointer, '单条版本定义');

    let auxiliary = pointer + offset;
    const labels = [];
    for (let i = 0; i < count; i++) {
        need(auxiliary <= end - 8, 'elf', '版本名称跳出所属定义。');
        const node = range(section.data, auxiliary, 8, '版本辅助链');
        labels.push(cstr(strings, node.readUInt32LE(0), 'GNU 版本名称'));
        const step = node.readUInt32LE(4);
        need(i === count - 1 ? step === 0 : step >= 8, 'elf', '版本辅助链与项数不一致。');
        auxiliary += step;
    }
    return { index, version: labels[0], parents: labels.slice(1), next: following ? end : null };
}

export function versionDefinitions(layout) {
    const section = single(layout, kind.verdef, false);
    if (!section) return new Map();
    const strings = linked(layout, section, kind.strtab).data;
    const count = int(section.info, 1, 128, '版本定义项数', 'elf');
    const items = new Map();
    let cursor = 0;
    for (let offset = 0; offset < count; offset++) {
        need(cursor !== null, 'elf', '版本定义提前结束。');
        const { next, ...value } = definition(section, strings, cursor);
        need(!items.has(value.index), 'elf', '版本索引重复。', value);
        items.set(value.index, value);
        cursor = next;
    }
    need(cursor === null, 'elf', '版本定义的实际项数不一致。');
    const labels = new Set([...items.values()].map((item) => item.version));
    need(labels.size === items.size && [...items.values()].every((item) =>
        item.parents.every((parent) => parent !== item.version && labels.has(parent))),
    'elf', '版本名称或父链存在歧义。');
    return items;
}

export function symbolVersions(layout, symbols, count) {
    const view = single(layout, kind.versym, false);
    const definitions = versionDefinitions(layout);
    if (!view) return Array.from({ length: count }, () => ({ version: null, isDefault: true }));
    need(view.link === symbols.index && view.data.length === count * 2,
        'elf', '符号与版本向量不能逐项对应。');
    return Array.from({ length: count }, (_, index) => {
        const raw = view.data.readUInt16LE(index * 2);
        const versionIndex = raw & 0x7fff;
        return {
            version: definitions.get(versionIndex)?.version ?? null,
            versionIndex,
            isDefault: (raw & 0x8000) === 0,
        };
    });
}

export function buildIdentity(layout) {
    const noteSection = layout.sections.find((item) => item.type === kind.note && item.name === '.note.gnu.build-id');
    if (!noteSection) return null;
    let cursor = 0;
    const aligned = (value) => Math.ceil(value / 4) * 4;
    while (cursor < noteSection.data.length) {
        const prefix = range(noteSection.data, cursor, 12, 'GNU note');
        const names = prefix.readUInt32LE(0);
        const payload = prefix.readUInt32LE(4);
        const noteType = prefix.readUInt32LE(8);
        cursor += 12;
        const owner = range(noteSection.data, cursor, names, 'note 名称');
        const bytes = range(noteSection.data, cursor + aligned(names), payload, 'note 内容');
        cursor += aligned(names) + aligned(payload);
        if (noteType === 3 && owner.equals(Buffer.from([71, 78, 85, 0]))) {
            int(payload, 4, 64, 'build ID 长度', 'elf');
            return bytes.toString('hex');
        }
    }
    return null;
}

