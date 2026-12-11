
import { constants } from 'node:fs';
import { lstat, mkdir, open, link, unlink, opendir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { GateError, need, isDigest, sha, int, canonical, parseJSON } from '../common.mjs';
import { verifyReceipt, archiveLimit, summary } from './contract.mjs';
import { elfMax } from '../elf/format.mjs';

const noLink = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
const maxArchived = 5000;

async function dir(path, create) {
    if (create) await mkdir(path, { recursive: true, mode: 0o700 });
    try {
        const stat = await lstat(path);
        need(stat.isDirectory() && !stat.isSymbolicLink(), 'archive', '档案目录必须为普通目录。');
    } catch (error) {
        if (error.code === 'ENOENT') throw new GateError('not-found', '档案位置不存在。');
        throw error;
    }
}

async function bounded(path, max) {
    let fd;
    try {
        fd = await open(path, noLink);
    } catch (error) {
        if (error.code === 'ENOENT') throw new GateError('not-found', '对应档案对象不存在。');
        if (error.code === 'ELOOP') throw new GateError('integrity', '档案对象不能是符号链接。');
        throw error;
    }
    try {
        const info = await fd.stat();
        need(info.isFile() && info.size <= max && info.size > 0, 'integrity',
            '档案对象文件类型或长度异常。');
        const data = Buffer.alloc(info.size + 1);
        let offset = 0;
        while (offset < data.length) {
            const { bytesRead } = await fd.read(data, offset, data.length - offset, offset);
            if (!bytesRead) break;
            offset += bytesRead;
        }
        need(offset === info.size, 'integrity', '档案读取中长度变化。');
        return data.subarray(0, offset);
    } finally {
        await fd.close();
    }
}

function named(id, label) {
    need(isDigest(id), 'input', label + '须为小写完整 SHA‑256。');
    return id;
}

async function addOnce(directory, filename, bytes, max) {
    const file = join(directory, filename);
    const work = join(directory, '.pending-' + randomUUID());
    try {
        const handle = await open(work, 'wx', 0o600);
        try {
            await handle.writeFile(bytes);
            await handle.sync();
        } finally {
            await handle.close();
        }
        try {
            await link(work, file);
            const parent = await open(directory, constants.O_RDONLY);
            try {
                await parent.sync();
            } finally {
                await parent.close();
            }
            return false;
        } catch (error) {
            if (error.code !== 'EEXIST') throw error;
            need((await bounded(file, max)).equals(bytes), 'integrity',
                '同编号对象内容冲突，保持现有对象。', { filename });
            return true;
        }
    } finally {
        await unlink(work).catch((error) => {
            if (error.code !== 'ENOENT') throw error;
        });
    }
}

export class Ledger {
    constructor(root) {
        need(typeof root === 'string' && root.length && !root.includes('\0'), 'input', '缺少存档目录。');
        this.root = resolve(root);
        this.receipts = join(this.root, 'handoff-1');
        this.objects = join(this.root, 'elf-1');
    }

    async prepare(create) {
        await dir(this.root, create);
        await dir(this.receipts, create);
        await dir(this.objects, create);
    }

    async put(receipt, source) {
        const verified = verifyReceipt(receipt, source);
        const bytes = Buffer.from(canonical(verified) + '\n', 'utf8');
        await this.prepare(true);
        const reusedBytes = await addOnce(this.objects, verified.image.sha256, source, elfMax);
        const reusedReceipt = await addOnce(this.receipts, verified.id + '.json', bytes, archiveLimit + 1);
        return { reusedBytes, reusedReceipt, receipt: verified };
    }

    async read(id) {
        const file = named(id, '编号') + '.json';
        await this.prepare(false);
        const wrapped = parseJSON((await bounded(join(this.receipts, file), archiveLimit + 1)).toString('utf8'), '回执');
        need(wrapped?.id === id, 'integrity', '原编号与档案路径不符。');
        const original = wrapped.image?.sha256;
        const bytes = await bounded(join(this.objects, named(original, '原件摘要')), elfMax);
        need(sha(bytes) === original, 'integrity', '原件摘要校验失败。');
        return { receipt: verifyReceipt(wrapped, bytes), bytes };
    }

    async list({ limit = 20, after = '' } = {}) {
        int(limit, 1, 50, '页大小');
        if (after) named(after, '页起点');
        await this.prepare(false);
        const candidates = [];
        let scanned = 0;
        const handle = await opendir(this.receipts);
        for await (const entry of handle) {
            need(++scanned <= maxArchived, 'archive-budget', '目录超过单次索引预算。');
            if (entry.name.endsWith('.json') && isDigest(entry.name.slice(0, -5))) {
                const id = entry.name.slice(0, -5);
                if (id > after) candidates.push(id);
            }
        }
        candidates.sort();
        const selected = candidates.slice(0, limit);
        const items = [];
        for (const id of selected) {
            try {
                const { receipt } = await this.read(id);
                items.push({ valid: true, ...summary(receipt) });
            } catch (error) {
                if (!(error instanceof GateError)) throw error;
                items.push({ id, valid: false, code: error.code });
            }
        }
        return { items, next: candidates.length > limit ? selected.at(-1) : null };
    }
}

