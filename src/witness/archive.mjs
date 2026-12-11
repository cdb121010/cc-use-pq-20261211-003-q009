
import { constants } from 'node:fs';
import { lstat, mkdir, open, link, unlink, opendir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { GateError, need, isDigest, sha, int, canonical, parseJSON, fingerprint } from '../common.mjs';
import { elfMax } from '../elf/format.mjs';
import { readImage } from '../elf/image.mjs';
import { diagnoseRow } from '../qualify/decision.mjs';
import { normalizeWitnessPlan, witnessCallBudget } from './manifest.mjs';
import { analyzeWitness, observationFromDocument } from './analyze.mjs';

export const witnessArchiveLimit = 128 * 1024;
const noLink = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

async function ensureDir(path, create) {
    if (create) await mkdir(path, { recursive: true, mode: 0o700 });
    try {
        const stat = await lstat(path);
        need(stat.isDirectory() && !stat.isSymbolicLink(), 'archive', '见证档案目录必须为普通目录。');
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
        if (error.code === 'ENOENT') throw new GateError('not-found', '对应见证档案对象不存在。');
        if (error.code === 'ELOOP') throw new GateError('integrity', '档案对象不能是符号链接。');
        throw error;
    }
    try {
        const info = await fd.stat();
        need(info.isFile() && info.size <= max && info.size > 0, 'integrity',
            '见证档案文件类型或长度异常。');
        const data = Buffer.alloc(info.size + 1);
        let offset = 0;
        while (offset < data.length) {
            const { bytesRead } = await fd.read(data, offset, data.length - offset, offset);
            if (!bytesRead) break;
            offset += bytesRead;
        }
        need(offset === info.size, 'integrity', '见证档案读取中长度变化。');
        return data.subarray(0, offset);
    } finally {
        await fd.close();
    }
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
            return false;
        } catch (error) {
            if (error.code !== 'EEXIST') throw error;
            need((await bounded(file, max)).equals(bytes), 'integrity',
                '同编号见证对象内容冲突，保持现有对象。', { filename });
            return true;
        }
    } finally {
        await unlink(work).catch((error) => {
            if (error.code !== 'ENOENT') throw error;
        });
    }
}

/* 首次归档：把探针轨迹与构件字节固化为带编号的见证会话。 */
export function attestWitness({ plan, run }) {
    const normalized = normalizeWitnessPlan(plan);
    need(Array.isArray(run?.traces) && run.traces.length === normalized.calls.length,
        'integrity', '见证轨迹条数与清单不符。');
    const artifactByName = new Map(run.artifacts.map((entry) => [entry.name, entry]));
    const images = [];
    const calls = normalized.calls.map((call, index) => {
        const trace = run.traces[index];
        const artifact = artifactByName.get(call.artifact);
        need(trace && artifact && trace.callId === call.id && trace.owner === artifact.path,
            'integrity', '见证轨迹与构件身份未对齐。', { call: call.id });
        const image = readImage(artifact.bytes);
        if (!images.some((item) => item.sha256 === artifact.image)) {
            images.push({ name: artifact.name, sha256: artifact.image, buildId: image.buildId });
        }
        const row = {
            scenario: call.id,
            version: call.version,
            observed: 'bound',
            address: trace.bindOffset,
            output: { status: trace.returnStatus, ...trace.output },
        };
        const qualification = diagnoseRow(row, image, call);
        const witness = analyzeWitness(trace, artifact.bytes, qualification);
        const witnessBytes = Buffer.byteLength(canonical(witness), 'utf8');
        need(witnessBytes <= witnessCallBudget, 'archive-budget',
            '单次调用的运行见证超过 16 KiB 预算。', { call: call.id, witnessBytes, limit: witnessCallBudget });
        return {
            id: call.id,
            artifact: call.artifact,
            image: artifact.image,
            buildId: image.buildId,
            version: call.version,
            input: { count: call.count, spread: call.spread, gain: call.gain },
            binding: { address: trace.bindOffset, owner: trace.owner },
            returned: { status: trace.returnStatus, output: trace.output },
            qualification,
            witness,
            witnessBytes,
        };
    });

    const body = {
        schema: 1,
        kind: 'heat-witness-run',
        name: normalized.name,
        plan: normalized,
        planFingerprint: fingerprint(normalized),
        runtime: { platform: process.platform, arch: process.arch, witness: run.probeHash },
        images,
        calls,
    };
    return { id: fingerprint(body), ...body };
}

/*
 * 归档后验证：不信任档案里的结论，用 elf-1 中留存的构件原件重算
 * 原有资格与见证判定，并核对会话摘要。
 */
export function verifyWitnessSession(session, bytesBySha) {
    need(session && typeof session === 'object', 'integrity', '见证档案无效。');
    const bodyKeys = ['id', 'schema', 'kind', 'name', 'plan', 'planFingerprint', 'runtime', 'images', 'calls'];
    need(Object.keys(session).length === bodyKeys.length
        && bodyKeys.every((key) => Object.hasOwn(session, key)), 'integrity', '见证会话字段不符合契约。');
    need(session.schema === 1 && session.kind === 'heat-witness-run' && isDigest(session.id),
        'integrity', '见证会话头无效。');
    const { id, ...body } = session;
    need(fingerprint(body) === id, 'integrity', '见证会话摘要和内容不符。');
    const plan = normalizeWitnessPlan(session.plan);
    need(canonical(plan) === canonical(session.plan)
        && session.planFingerprint === fingerprint(plan), 'integrity', '见证清单无法复算。');
    need(session.runtime?.platform === 'linux' && session.runtime?.arch === 'x64'
        && isDigest(session.runtime?.witness), 'integrity', '见证运行环境身份无效。');
    need(Array.isArray(session.images) && Array.isArray(session.calls)
        && session.calls.length === plan.calls.length, 'integrity', '见证调用条数不符。');

    for (const [index, call] of session.calls.entries()) {
        const planCall = plan.calls[index];
        need(call.id === planCall.id && call.artifact === planCall.artifact
            && call.version === planCall.version
            && canonical(call.input) === canonical({
                count: planCall.count, spread: planCall.spread, gain: planCall.gain,
            }), 'integrity', '归档调用与清单顺序或输入不一致。', { index });
        const bytes = bytesBySha.get(call.image);
        need(Buffer.isBuffer(bytes) && sha(bytes) === call.image, 'integrity',
            '见证引用的构件原件缺失或摘要不符。', { call: call.id });
        const image = readImage(bytes);
        need(image.buildId === call.buildId, 'integrity', '构件 Build-ID 与见证档案不符。');
        const row = {
            scenario: call.id,
            version: call.version,
            observed: 'bound',
            address: call.binding?.address,
            output: { status: call.returned?.status, ...call.returned?.output },
        };
        const qualification = diagnoseRow(row, image, planCall);
        need(canonical(qualification) === canonical(call.qualification), 'integrity',
            '原有资格结论无法从原件与终值复算。', { call: call.id });

        const witnessBytes = Buffer.byteLength(canonical(call.witness), 'utf8');
        need(call.witnessBytes === witnessBytes && witnessBytes <= witnessCallBudget, 'archive-budget',
            '单次调用见证长度记录不符或超过 16 KiB。', { call: call.id, witnessBytes });
        const observation = observationFromDocument(call.witness, call.binding?.owner ?? null);
        const rebuilt = analyzeWitness(observation, bytes, qualification);
        need(canonical(rebuilt) === canonical(call.witness), 'integrity',
            '见证结论无法从归档轨迹与构件代码区复算。', { call: call.id });
    }
    return session;
}

export class WitnessLedger {
    constructor(root) {
        need(typeof root === 'string' && root.length && !root.includes('\0'), 'input', '缺少见证存档目录。');
        this.root = resolve(root);
        this.sessions = join(this.root, 'witness-1');
        this.objects = join(this.root, 'elf-1');
    }

    async prepare(create) {
        await ensureDir(this.root, create);
        await ensureDir(this.sessions, create);
        await ensureDir(this.objects, create);
    }

    async put(session, artifacts) {
        const bytesBySha = new Map(artifacts.map((entry) => [entry.image, entry.bytes]));
        verifyWitnessSession(session, bytesBySha);
        await this.prepare(true);
        const sessionBytes = Buffer.from(canonical(session) + '\n', 'utf8');
        const reusedSession = await addOnce(this.sessions, session.id + '.json',
            sessionBytes, witnessArchiveLimit + 1);
        const reusedObjects = [];
        for (const entry of artifacts) {
            reusedObjects.push(await addOnce(this.objects, entry.image, entry.bytes, elfMax));
        }
        return { reusedSession, reusedObjects };
    }

    async read(id) {
        need(isDigest(id), 'input', '见证编号须为小写完整 SHA-256。');
        await this.prepare(false);
        const wrapped = parseJSON(
            (await bounded(join(this.sessions, id + '.json'), witnessArchiveLimit + 1)).toString('utf8'),
            '见证档案');
        need(wrapped?.id === id, 'integrity', '见证原编号与档案路径不符。');
        const bytesBySha = new Map();
        for (const image of wrapped.images ?? []) {
            need(isDigest(image?.sha256), 'integrity', '见证档案的原件摘要无效。');
            const bytes = await bounded(join(this.objects, image.sha256), elfMax);
            need(sha(bytes) === image.sha256, 'integrity', '见证原件摘要校验失败。');
            bytesBySha.set(image.sha256, bytes);
        }
        const session = verifyWitnessSession(wrapped, bytesBySha);
        return { session, images: bytesBySha };
    }

    async list({ limit = 20 } = {}) {
        int(limit, 1, 50, '页大小');
        await this.prepare(false);
        const items = [];
        const handle = await opendir(this.sessions);
        for await (const entry of handle) {
            if (entry.name.endsWith('.json') && isDigest(entry.name.slice(0, -5))) {
                try {
                    const { session } = await this.read(entry.name.slice(0, -5));
                    items.push({ id: session.id, name: session.name,
                        verdicts: session.calls.map((call) => call.witness.verdict) });
                } catch (error) {
                    if (!(error instanceof GateError)) throw error;
                    items.push({ id: entry.name.slice(0, -5), valid: false, code: error.code });
                }
            }
        }
        items.sort((a, b) => (a.id < b.id ? -1 : 1));
        return { items: items.slice(0, limit) };
    }
}
