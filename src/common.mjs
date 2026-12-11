
import { createHash } from 'node:crypto';

export class GateError extends Error {
    constructor(code, message, details) {
        super(message);
        this.code = code;
        if (details !== undefined) this.details = details;
    }
}

export function need(condition, code, message, details) {
    if (!condition) throw new GateError(code, message, details);
}

export function int(value, min, max, label, code = 'input') {
    need(Number.isSafeInteger(value) && value >= min && value <= max, code,
        label + ' 超出范围。', { min, max });
    return value;
}

export function record(value, fields, label, code = 'input') {
    need(value !== null && typeof value === 'object' && !Array.isArray(value)
        && Object.getPrototypeOf(value) === Object.prototype, code, label + ' 须为对象。');
    need(Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key)),
        code, label + ' 的字段不符合契约。');
    return value;
}

export function token(value, label) {
    need(typeof value === 'string' && /^[a-z][a-z0-9-]{0,39}$/u.test(value), 'input', label + ' 不是可用标识。');
    return value;
}

export function isDigest(value) {
    return typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value);
}

export function canonical(value) {
    const active = new Set();
    function encode(item) {
        if (item === null || ['boolean', 'string'].includes(typeof item)) return JSON.stringify(item);
        if (typeof item === 'number') {
            need(Number.isSafeInteger(item) && !Object.is(item, -0), 'integrity', '封存数字须为安全整数。');
            return String(item);
        }
        need(item && !active.has(item), 'integrity', '缔结对象存在循环或缺项。');
        active.add(item);
        let text;
        if (Array.isArray(item)) {
            need(Object.keys(item).length === item.length, 'integrity', '封存向量存在缺项。');
            text = '[' + Array.from(item, encode).join(',') + ']';
        } else {
            need(Object.getPrototypeOf(item) === Object.prototype, 'integrity', '封存对象类型无效。');
            text = '{' + Object.keys(item).sort().map((key) => JSON.stringify(key) + ':' + encode(item[key])).join(',') + '}';
        }
        active.delete(item);
        return text;
    }
    return encode(value);
}

export function sha(bytes) {
    return createHash('sha256').update(bytes).digest('hex');
}
export function fingerprint(value) {
    return sha(canonical(value));
}

export function parseJSON(text, label) {
    try {
        return JSON.parse(text);
    } catch {
        throw new GateError('input', label + ' 不是 JSON。');
    }
}

