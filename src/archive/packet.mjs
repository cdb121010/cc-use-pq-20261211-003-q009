
import { open, rename, unlink } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { canonical, fingerprint, sha, need, int, record, isDigest } from '../common.mjs';
import { archiveLimit, verifyReceipt } from './contract.mjs';
import { elfMax } from '../elf/format.mjs';

const maxReceipts = 12;
const maxPacket = 4 * 1024 * 1024;
const maxObjects = 12;

function order(entries, identify, name) {
    const ids = entries.map(identify);
    need(ids.every(isDigest) && ids.every((id, index) => index === 0 || ids[index - 1] < id),
        'packet', name + '标识无效或没有严格按顺序排列。');
}

function imageBag(items) {
    need(Array.isArray(items), 'packet', '原件清单要用向量。');
    int(items.length, 1, maxObjects, '原件数', 'packet');
    order(items, (item) => item?.digest, '原件');
    const map = new Map();
    for (const item of items) {
        record(item, ['digest', 'encoding', 'bytes'], '原件项', 'packet');
        need(item.encoding === 'base64' && typeof item.bytes === 'string'
            && item.bytes.length <= Math.ceil(elfMax / 3) * 4, 'packet', '原件编码或长度有误。');
        const data = Buffer.from(item.bytes, 'base64');
        need(data.length <= elfMax && data.toString('base64') === item.bytes && sha(data) === item.digest,
            'packet', '原件字节与固定身份不符。');
        map.set(item.digest, data);
    }
    return map;
}

function receiptBag(items, originals) {
    need(Array.isArray(items), 'packet', '回执清单要用向量。');
    int(items.length, 1, maxReceipts, '回执数', 'packet');
    order(items, (item) => item?.id, '回执');
    const used = new Set();
    const ready = [];
    for (const entry of items) {
        need(Buffer.byteLength(canonical(entry)) <= archiveLimit, 'packet', '回执超出单条限长。');
        const image = entry?.image?.sha256;
        need(originals.has(image), 'packet', '缺少本次试验的原件。', { id: entry?.id });
        used.add(image);
        const bytes = originals.get(image);
        const receipt = verifyReceipt(entry, bytes);
        ready.push({ receipt, bytes });
    }
    need(used.size === originals.size, 'packet', '包中包含多余的未引用原件。');
    return ready;
}

export function verifyPacket(packet) {
    record(packet, ['id', 'schema', 'originals', 'receipts'], '交换包', 'packet');
    const { id, ...body } = packet;
    need(packet.schema === 1 && isDigest(id), 'packet', '未知档案包类型或指纹。');
    need(Buffer.byteLength(canonical(packet)) <= maxPacket, 'packet', '交换包超过限长。');
    need(fingerprint(body) === id, 'packet', '交换包摘要和内容不符。');
    const origins = imageBag(packet.originals);
    const receipts = receiptBag(packet.receipts, origins);
    return { id, receipts, originals: origins.size };
}

export async function makePacket(ledger, ids) {
    need(Array.isArray(ids) && new Set(ids).size === ids.length && ids.every(isDigest),
        'input', '被导出编号需要不同且完整。');
    int(ids.length, 1, maxReceipts, '导出数量');
    const originals = new Map();
    const receipts = [];
    for (const id of [...ids].sort()) {
        const { receipt, bytes } = await ledger.read(id);
        const key = receipt.image.sha256;
        originals.set(key, { digest: key, encoding: 'base64', bytes: bytes.toString('base64') });
        receipts.push(receipt);
    }
    const body = {
        schema: 1,
        originals: [...originals.values()].sort((a, b) => a.digest < b.digest ? -1 : 1),
        receipts,
    };
    const packet = { id: fingerprint(body), ...body };
    verifyPacket(packet);
    return packet;
}

export async function savePacket(filename, packet) {
    const target = resolve(filename);
    const temporary = join(dirname(target), '.packet-' + randomUUID());
    const text = canonical(packet) + '\n';
    try {
        const fd = await open(temporary, 'wx', 0o600);
        try {
            await fd.writeFile(text);
            await fd.sync();
        } finally {
            await fd.close();
        }
        await rename(temporary, target);
    } finally {
        await unlink(temporary).catch((error) => {
            if (error.code !== 'ENOENT') throw error;
        });
    }
    return { id: packet.id, bytes: Buffer.byteLength(text), receipts: packet.receipts.map((item) => item.id) };
}

export async function readPacket(filename) {
    const fd = await open(filename, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try {
        const info = await fd.stat();
        need(info.isFile() && info.size > 0 && info.size <= maxPacket + 1, 'packet', '交换包文件类型或长度无效。');
        const buffer = Buffer.alloc(info.size + 1);
        let offset = 0;
        while (offset < buffer.length) {
            const { bytesRead } = await fd.read(buffer, offset, buffer.length - offset, offset);
            if (!bytesRead) break;
            offset += bytesRead;
        }
        need(offset === info.size, 'packet', '交换包在读出时更改长度。');
        let packet;
        try {
            packet = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, offset)));
        } catch {
            need(false, 'packet', '交换包不是规范 UTF-8 JSON。');
        }
        return verifyPacket(packet);
    } finally {
        await fd.close();
    }
}

export async function acceptPacket(ledger, filename) {
    const packet = await readPacket(filename);
    const registered = [];
    for (const { receipt, bytes } of packet.receipts) {
        const put = await ledger.put(receipt, bytes);
        registered.push({ id: receipt.id, reused: put.reusedReceipt, verdict: receipt.decision.verdict });
    }
    return { id: packet.id, registered };
}

