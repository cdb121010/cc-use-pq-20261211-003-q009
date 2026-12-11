
import { parseArgs } from 'node:util';
import { Ledger } from './archive/receipts.mjs';
import { makePacket, savePacket, acceptPacket } from './archive/packet.mjs';
import { inspectOutcome, locate, outcomeIndex } from './qualify/workbench.mjs';
import { planCoverage } from './qualify/coverage.mjs';
import { inspectArtifact } from './probe/session.mjs';
import { summary } from './archive/contract.mjs';
import { compare } from './qualify/matrix.mjs';
import { runFile, runMatrix, replay, inspect } from './qualify/service.mjs';
import { runWitnessFile, showWitness } from './witness/service.mjs';
import { GateError, need, int } from './common.mjs';

const help = `供热量测驱动换版台
  node src/main.mjs image NAME
  node src/main.mjs run NAME --plan FILE --store DIR [--deadline N]
  node src/main.mjs matrix NAME NAME [NAME] --plan FILE --store DIR
  node src/main.mjs witness --plan FILE --store DIR [--deadline N]
  node src/main.mjs witness ID --store DIR [--call CALL]
  node src/main.mjs verify ID --store DIR
  node src/main.mjs inspect ID --store DIR [--scenario ID] [--request VERSION]
  node src/main.mjs compare ID ID --store DIR
  node src/main.mjs locate ID ID --store DIR [--sample CASE/VERSION]
  node src/main.mjs code ID --scenario CASE --request VERSION --store DIR [--length N]
  node src/main.mjs coverage ID --store DIR
  node src/main.mjs next ID --store DIR [--limit N]
  node src/main.mjs export ID [ID...] --store DIR --packet FILE
  node src/main.mjs import --store DIR --packet FILE
  node src/main.mjs replay ID --store DIR [--deadline N]
  node src/main.mjs list --store DIR [--limit N] [--after ID]`;

const verbs = Object.freeze({
    image: { bounds: [1, 1], options: [] },
    run: { bounds: [1, 1], options: ['store', 'plan', 'deadline'], require: ['store', 'plan'] },
    matrix: { bounds: [2, 3], options: ['store', 'plan', 'deadline'], require: ['store', 'plan'] },
    witness: { bounds: [0, 1], options: ['store', 'plan', 'call', 'deadline'], require: ['store'] },
    verify: { bounds: [1, 1], options: ['store'], require: ['store'] },
    inspect: { bounds: [1, 1], options: ['store', 'scenario', 'request'], require: ['store'] },
    compare: { bounds: [2, 2], options: ['store'], require: ['store'] },
    locate: { bounds: [2, 2], options: ['store', 'sample'], require: ['store'] },
    code: { bounds: [1, 1], options: ['store', 'scenario', 'request', 'length'],
        require: ['store', 'scenario', 'request'] },
    coverage: { bounds: [1, 1], options: ['store'], require: ['store'] },
    next: { bounds: [1, 1], options: ['store', 'limit'], require: ['store'] },
    export: { bounds: [1, 12], options: ['store', 'packet'], require: ['store', 'packet'] },
    import: { bounds: [0, 0], options: ['store', 'packet'], require: ['store', 'packet'] },
    replay: { bounds: [1, 1], options: ['store', 'deadline'], require: ['store'] },
    list: { bounds: [0, 0], options: ['store', 'limit', 'after'], require: ['store'] },
});

function optionsFor(action, args) {
    need(Object.hasOwn(verbs, action), 'usage', '未知指令。', { action });
    const spec = verbs[action];
    const options = Object.fromEntries(spec.options.map((name) => [name, { type: 'string' }]));
    let parsed;
    try {
        parsed = parseArgs({ args, allowPositionals: true, tokens: true, options });
    } catch (error) {
        throw new GateError('usage', error.message);
    }
    int(parsed.positionals.length, ...spec.bounds, '指令参数数目', 'usage');
    const supplied = parsed.tokens.filter((token) => token.kind === 'option').map((token) => token.name);
    need(supplied.length === new Set(supplied).size, 'usage', '选项须唯一。');
    for (const key of spec.require ?? []) need(parsed.values[key], 'usage', '缺少 --' + key + '。');
    return parsed;
}

function numberOption(value, low, high, explanation) {
    if (value === undefined) return undefined;
    need(/^[1-9][0-9]{0,5}$/u.test(value), 'usage', explanation + ' 必须为正整数。');
    return int(Number(value), low, high, explanation, 'usage');
}

async function handle(action, values, positionals) {
    if (action === 'image') return inspectArtifact(positionals[0]);
    const settings = { timeoutMs: numberOption(values.deadline, 100, 5000, '探针时间') };
    if (action === 'witness') {
        if (positionals[0]) return showWitness(values.store, positionals[0], values.call);
        need(values.plan, 'usage', '运行见证需要 --plan。');
        return runWitnessFile(values.store, values.plan, settings);
    }
    const ledger = new Ledger(values.store);
    if (action === 'run') return runFile(ledger, positionals[0], values.plan, settings);
    if (action === 'matrix') return runMatrix(ledger, positionals, values.plan, settings);
    if (action === 'list') return ledger.list({ after: values.after, limit: numberOption(values.limit, 1, 50, '每页条目') });
    if (action === 'locate') return locate(ledger, ...positionals, values.sample);
    if (action === 'code') {
        const length = numberOption(values.length, 1, 64, '指令片段');
        return inspectOutcome(ledger, positionals[0], values.scenario, values.request, length);
    }
    if (action === 'export') return savePacket(values.packet, await makePacket(ledger, positionals));
    if (action === 'import') return acceptPacket(ledger, values.packet);
    if (action === 'replay') return replay(ledger, positionals[0], settings);
    const first = await ledger.read(positionals[0]);
    if (action === 'verify') return { verified: true, ...summary(first.receipt) };
    if (action === 'coverage') return planCoverage(first.receipt);
    if (action === 'next') return outcomeIndex(first.receipt, numberOption(values.limit, 1, 50, '优先范围'));
    if (action === 'inspect') return inspect(first.receipt, values, first.bytes);
    const second = await ledger.read(positionals[1]);
    return compare(first.receipt, second.receipt);
}

try {
    const [action, ...args] = process.argv.slice(2);
    if (action === '-h' || action === '--help') {
        console.log(help);
    } else {
        const { values, positionals } = optionsFor(action, args);
        const result = await handle(action, values, positionals);
        console.log(JSON.stringify(result, null, 2));
    }
} catch (error) {
    const code = error instanceof GateError ? error.code : 'io';
    console.error(JSON.stringify({ code, message: error.message, details: error.details }));
    process.exitCode = code === 'usage' || code === 'input' ? 2 : 1;
}



