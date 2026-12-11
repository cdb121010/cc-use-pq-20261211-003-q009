
import { spawn } from 'node:child_process';
import { readFile, realpath } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { GateError, need, int, sha } from '../common.mjs';
import { imageBytes } from '../elf/image.mjs';
import { imageReport } from '../elf/evidence.mjs';
import { normalize, requests, wireSpec } from './inputs.mjs';
import { parseProbe } from './transcript.mjs';

const artifacts = Object.freeze(['candidate', 'legacy', 'drift']);
const maxOutput = 128 * 1024;
const root = fileURLToPath(new URL('../../', import.meta.url));

export function available() {
    return [...artifacts];
}

export function buildDirectory() {
    const suffix = sha(root).slice(0, 20);
    return resolve(process.env.HEAT_BUILD ?? join(tmpdir(), 'heat-meter-' + process.getuid() + '-' + suffix));
}

export function candidateFile(name, build = buildDirectory()) {
    need(artifacts.includes(name), 'input', '仅可运行随仓库构建的固定台架构件。', { artifacts });
    return join(build, name + '.so');
}

export function launch(executable, path, input, timeoutMs) {
    int(timeoutMs, 100, 5000, '探针等待时间');
    return new Promise((done, fail) => {
        const worker = spawn(executable, [path], {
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
            if (stopCause) {
                finish(new GateError(stopCause, '原生采集未在预算内完成。'));
            } else {
                finish(null, { code, signal, output, diagnostic });
            }
        });
        worker.stdin.on('error', (error) => {
            if (error.code !== 'EPIPE') stop('probe-input');
        });
        worker.stdin.end(input);
    });
}

export async function inspectArtifact(name) {
    return imageReport(await imageBytes(candidateFile(name)));
}

export async function captureRun({ name, plan, timeoutMs = 900 }) {
    const normalized = normalize(plan);
    need(process.platform === 'linux' && process.arch === 'x64', 'probe-start', '探针必须运行在 Linux x86-64。');
    const path = await realpath(candidateFile(name));
    const probe = await realpath(join(buildDirectory(), 'probe'));
    const bytes = await imageBytes(path);
    const image = sha(bytes);
    const probeHash = sha(await readFile(probe));
    const expected = requests(normalized);
    const observation = await launch(probe, path, wireSpec(expected), timeoutMs);
    need(image === sha(await imageBytes(path)) && probeHash === sha(await readFile(probe)), 'probe-changing',
        '运行期间构件或工位程序发生变化。');
    const rows = parseProbe(observation.output, expected, path);
    need(observation.code === 0 && !observation.signal && observation.diagnostic.length === 0,
        'probe', '探针未正常退出。', { code: observation.code, signal: observation.signal });
    return {
        bytes,
        capture: { runtime: { platform: process.platform, arch: process.arch, probe: probeHash }, image, rows },
    };
}



