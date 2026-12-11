
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { readPlan } from '../src/probe/inputs.mjs';

export const full = await readPlan(new URL('../fixtures/full.json', import.meta.url));
export const oldOnly = await readPlan(new URL('../fixtures/legacy.json', import.meta.url));
export const quiet = await readPlan(new URL('../fixtures/quiet.json', import.meta.url));

export async function folder(t) {
    const dir = await mkdtemp(join(tmpdir(), 'heat-test-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    return dir;
}

export function cli(...args) {
    const result = spawnSync(process.execPath, ['src/main.mjs', ...args], {
        cwd: new URL('../', import.meta.url), encoding: 'utf8', timeout: 9000,
    });
    if (result.error) throw result.error;
    return {
        code: result.status,
        result: result.stdout ? JSON.parse(result.stdout) : null,
        error: result.stderr ? JSON.parse(result.stderr) : null,
    };
}

export function row(receipt, scenario, request = 'default') {
    return receipt.decision.rows.find((item) => item.scenario === scenario && item.request === request);
}

