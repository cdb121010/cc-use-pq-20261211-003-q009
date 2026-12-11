
import { readImage } from '../elf/image.mjs';
import { normalize } from '../probe/inputs.mjs';
import { decide } from '../qualify/decision.mjs';
import { token, record, need, fingerprint, isDigest, canonical } from '../common.mjs';

export const archiveLimit = 96 * 1024;

export function fingerprintPlan(normalized) {
    const { schema, target, cases } = normalized;
    return fingerprint({ schema, target, cases });
}

export function attest({ name, plan, bytes, capture }) {
    token(name, '构件名称');
    const normalized = normalize(plan);
    const image = readImage(bytes);
    const result = decide(image, normalized, capture);
    const body = {
        schema: 1,
        name,
        plan: normalized,
        planFingerprint: fingerprintPlan(normalized),
        image,
        capture,
        decision: result,
    };
    const receipt = { id: fingerprint(body), ...body };
    need(Buffer.byteLength(canonical(receipt)) <= archiveLimit, 'archive-budget', '回执超过封存预算。');
    return receipt;
}

export function verifyReceipt(value, bytes) {
    record(value, ['id', 'schema', 'name', 'plan', 'planFingerprint', 'image', 'capture', 'decision'],
        '换版回执', 'integrity');
    need(value.schema === 1 && isDigest(value.id), 'integrity', '回执头无效。');
    const { id, ...body } = value;
    need(fingerprint(body) === id, 'integrity', '回执摘要和内容不符。');
    const result = attest({ ...value, bytes });
    need(result.id === id, 'integrity', '回执结论或构件身份无法从原件复算。');
    return result;
}

export function summary(value) {
    return {
        id: value.id,
        name: value.name,
        target: value.plan.target,
        verdict: value.decision.verdict,
        plan: value.plan.name,
        image: value.image.sha256,
        buildId: value.image.buildId,
        acceptedCalls: value.decision.acceptedCalls,
        controlledDenials: value.decision.controlledDenials,
        missingEvidence: value.decision.evidenceGaps,
        failures: value.decision.failures,
    };
}

