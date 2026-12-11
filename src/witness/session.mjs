
import { spawn } from 'node:child_process';
import { readFile, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { buildDirectory } from '../probe/session.mjs';
import { GateError, need, sha, int } from '../common.mjs';
import { imageBytes } from '../elf/image.mjs';
import { witnessArtifactFile, witnessWire } from './manifest.mjs';
import { parseWitness } from './trace.mjs';

const maxOutput = 256 * 1024;

export function witnessProbeFile(build = buildDirectory()) {
    return join(build, 'witness');
}

function runWitnessProcess(executable, wire, timeoutMs) {
    int(timeoutMs, 100, 5000, '见证探针等待时间');
    return new Promise((done, fail) => {
        const worker = spawn(executable, [], {
            shell: false,
            env: { LANG: 'C', LC_ALL: 'C' },
            stdio: ['pipe', 'pipe', 'pipe'],
        });
        let ended = false;
        let stopCause;
        let count = 0;
        const stdout = [];
        const stderr = [];
        const timer = setTimeout(() => stop('timeout'), timeoutMs);
        function stop(code) {
            if (stopCause) return;
            stopCause = code;
            worker.kill('SIGKILL');
        }
        function finish(error, data) {
            if (ended) return;
            ended = true;
            clearTimeout(timer);
            if (error) fail(error);
            else done(data);
        }
        function collect(list) {
            return (chunk) => {
                count += chunk.length;
                if (count > maxOutput) stop('probe-budget');
                if (!stopCause) list.push(chunk);
            };
        }
        worker.stdout.on('data', collect(stdout));
        worker.stderr.on('data', collect(stderr));
        worker.once('error', (error) => finish(new GateError('probe-start', error.message)));
        worker.once('close', (code, signal) => {
            const output = Buffer.concat(stdout).toString('utf8');
            const diagnostic = Buffer.concat(stderr).toString('utf8');
            if (stopCause) finish(new GateError(stopCause, '原生见证采集未在预算内完成。'));
            else finish(null, { code, signal, output, diagnostic });
        });
        worker.stdin.on('error', (error) => {
            if (error.code !== 'EPIPE') stop('probe-input');
        });
        worker.stdin.end(wire);
    });
}

/*
 * 按清单在同一个 witness 进程内顺序执行全部调用。每个调用的轨迹在解析层
 * 就按序号隔离；这里只负责构件/探针身份固定、进程预算与运行后身份复核。
 */
export async function captureWitnessRun(plan, { timeoutMs = 900 } = {}) {
    need(process.platform === 'linux' && process.arch === 'x64', 'probe-start',
        '运行见证必须运行在 Linux x86-64。');
    const build = buildDirectory();
    const probePath = await realpath(witnessProbeFile(build));
    const probeBytes = await readFile(probePath);
    const probeHash = sha(probeBytes);

    const artifacts = [];
    const byName = new Map();
    for (const call of plan.calls) {
        if (byName.has(call.artifact)) continue;
        const file = witnessArtifactFile(call.artifact, build);
        const path = await realpath(file);
        const bytes = await imageBytes(path);
        const entry = { name: call.artifact, path, bytes, image: sha(bytes) };
        byName.set(call.artifact, entry);
        artifacts.push(entry);
    }

    const ownerByIndex = plan.calls.map((call) => byName.get(call.artifact).path);
    const wire = witnessWire(plan, (index, name) => byName.get(name)?.path ?? ownerByIndex[index]);
    const observation = await runWitnessProcess(probePath, wire, timeoutMs);
    need(observation.code === 0 && !observation.signal && observation.diagnostic.length === 0,
        'witness', '见证探针未正常退出。',
        { code: observation.code, signal: observation.signal, diagnostic: observation.diagnostic.slice(0, 500) });

    need(sha(await readFile(probePath)) === probeHash, 'witness-changing',
        '见证探针在运行期间发生变化。');
    for (const entry of artifacts) {
        need(sha(await imageBytes(entry.path)) === entry.image, 'witness-changing',
            '见证构件在运行期间发生变化。', { artifact: entry.name });
    }

    const traces = parseWitness(observation.output, plan, ownerByIndex);
    return { probeHash, traces, artifacts };
}
