
import { mkdir, lstat, rename, mkdtemp, rm } from 'node:fs/promises';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { loadImage } from '../src/elf/image.mjs';
import { buildDirectory } from '../src/probe/session.mjs';
import { need } from '../src/common.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = buildDirectory();
const pathTo = (part) => join(root, 'fixtures', 'native', part);
await mkdir(output, { recursive: true, mode: 0o700 });
const existing = await lstat(output);
need(existing.isDirectory() && !existing.isSymbolicLink() && existing.uid === process.getuid(),
    'build', '本地构建目录须为本用户拥有的普通目录。');
const staging = await mkdtemp(join(output, '.native-'));
const flags = ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O2'];
const names = ['candidate', 'legacy', 'drift'];
try {
    const probe = join(staging, 'probe');
    execFileSync('cc', [...flags, pathTo('probe.c'), '-ldl', '-o', probe], { stdio: 'inherit' });
    for (const [mode, name] of names.entries()) {
        const target = join(staging, name + '.so');
        const script = pathTo(mode === 1 ? 'legacy.map' : 'dual.map');
        execFileSync('cc', [...flags, '-fPIC', '-shared', '-Wl,--build-id=sha1',
            '-Wl,--version-script=' + script, '-Wl,-soname,heat-meter.so', '-DMODE=' + mode,
            pathTo('meter.c'), '-o', target], { stdio: 'inherit' });
        await loadImage(target);
        await rename(target, join(output, basename(target)));
    }
    await rename(probe, join(output, 'probe'));
    const witness = join(staging, 'witness');
    execFileSync('cc', [...flags, pathTo('witness.c'), '-rdynamic', '-ldl', '-o', witness],
        { stdio: 'inherit' });
    await rename(witness, join(output, 'witness'));
    const drills = [['drill-restore', 1], ['drill-blind', 2]];
    for (const [name, kind] of drills) {
        const target = join(staging, name + '.so');
        execFileSync('cc', [...flags, '-fPIC', '-shared', '-Wl,--build-id=sha1',
            '-Wl,--version-script=' + pathTo('dual.map'), '-Wl,-soname,heat-meter.so',
            '-DDRILL_KIND=' + kind, pathTo('drill.c'), '-o', target], { stdio: 'inherit' });
        await loadImage(target);
        await rename(target, join(output, basename(target)));
    }
    console.log(JSON.stringify({ build: basename(output), fixtures: names, witness: 'witness',
        drills: drills.map(([name]) => name), path: dirname(output) }));
} finally {
    await rm(staging, { recursive: true, force: true });
}


