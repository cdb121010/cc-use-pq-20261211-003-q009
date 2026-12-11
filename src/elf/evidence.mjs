
import { parseELF, kind, range } from './format.mjs';
import { readImage } from './image.mjs';
import { int, need, isDigest, sha } from '../common.mjs';

const flags = [[1, 'execute'], [2, 'write'], [4, 'read']];

function renderSegment(segment) {
    return {
        location: segment.offset, runtime: segment.address, fileBytes: segment.fileSize,
        memoryBytes: segment.memorySize,
        permissions: flags.filter(([mask]) => (segment.flags & mask) !== 0).map(([, type]) => type),
    };
}

function dataOwner(layout, symbol) {
    const sections = layout.sections.filter((section) => (section.flags & 4) !== 0
        && symbol.offset >= section.offset && symbol.offset - section.offset <= section.length
        && symbol.length <= section.length - (symbol.offset - section.offset));
    const regions = layout.regions.filter((region) => region.type === 1 && (region.flags & 1) !== 0
        && symbol.address >= region.address && symbol.address - region.address <= region.fileSize
        && symbol.length <= region.fileSize - (symbol.address - region.address));
    need(sections.length === 1 && regions.length === 1, 'elf', '函数证物的文件区不是唯一拥有。');
    const section = sections[0];
    return {
        section: { name: section.name, address: section.address, offset: section.offset, bytes: section.length },
        segment: renderSegment(regions[0]),
    };
}

function showFields(layout) {
    return layout.sections.filter((item) => Object.values(kind).includes(item.type)).map((item) => ({
        name: item.name,
        offset: item.offset,
        bytes: item.length,
        linksTo: item.link === 0 ? null : layout.sections[item.link]?.name ?? null,
    }));
}

export function imageReport(bytes) {
    const image = readImage(bytes);
    const layout = parseELF(bytes);
    const defined = image.exports.map((entry) => ({
        ...entry,
        ...dataOwner(layout, entry),
        bytesSha256: sha(range(bytes, entry.offset, entry.length, '函数证物')),
    }));
    return {
        ...image, exports: defined,
        segments: layout.regions.filter(({ type }) => type === 1).map(renderSegment),
        fields: showFields(layout),
    };
}

export function snippet(bytes, expectedDigest, entry, count = 16) {
    int(count, 1, 64, '展示的指令字节量');
    need(isDigest(expectedDigest) && sha(bytes) === expectedDigest,
        'integrity', '请求的指令片段不属于这个原件。');
    const image = imageReport(bytes);
    const body = image.exports.find((item) => item.version === entry.resolved && item.offset === entry.fileOffset);
    need(body, 'integrity', '实际入口无法回指原文件中的唯一代码。');
    const excerpt = range(bytes, body.offset, Math.min(body.length, count), '运行位置片段');
    return {
        symbol: body.name, version: body.version, fileOffset: body.offset,
        section: body.section.name, segmentRuntime: body.segment.runtime,
        bodyDigest: body.bytesSha256, shownBytes: excerpt.length, bytes: excerpt.toString('hex'),
    };
}

export function explainDifference(left, right, a, b) {
    if (a.resolved === null || b.resolved === null) {
        return { comparable: false, missing: [!a.resolved ? 'left' : null, !b.resolved ? 'right' : null].filter(Boolean) };
    }
    const lhs = snippet(left, sha(left), a, 24);
    const rhs = snippet(right, sha(right), b, 24);
    const limit = Math.min(lhs.shownBytes, rhs.shownBytes);
    const collection = {
        leftBytes: lhs.shownBytes,
        rightBytes: rhs.shownBytes,
        bytewiseWindow: limit,
        leftDigest: lhs.bodyDigest,
        rightDigest: rhs.bodyDigest,
    };
    let divergence = null;
    for (let offset = 0; offset < limit; offset++) {
        const first = lhs.bytes.slice(offset * 2, offset * 2 + 2);
        const second = rhs.bytes.slice(offset * 2, offset * 2 + 2);
        if (first !== second) {
            divergence = { offset, left: first, right: second };
            break;
        }
    }
    const sameBody = lhs.bodyDigest === rhs.bodyDigest;
    const comparison = sameBody ? 'same-body' :
        divergence ? 'different-in-window' : 'different-beyond-window';
    return {
        comparable: true,
        left: lhs,
        right: rhs,
        divergence,
        sameBody,
        comparison,
        collection,
    };
}


