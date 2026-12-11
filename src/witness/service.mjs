
import { readWitnessPlan } from './manifest.mjs';
import { captureWitnessRun } from './session.mjs';
import { attestWitness, WitnessLedger } from './archive.mjs';
import { need } from '../common.mjs';

function siteSummary(site) {
    if (!site) return null;
    return {
        offset: site.offset,
        fileOffset: site.fileOffset,
        section: site.section,
        bytesMatch: site.bytesMatch,
        symbol: site.symbol ? {
            name: site.symbol.name,
            version: site.symbol.version,
            default: site.symbol.isDefault,
            address: site.symbol.address,
            delta: site.symbol.delta,
        } : null,
        instruction: site.instructionHex,
    };
}

function summarizeCall(call) {
    const witness = call.witness;
    return {
        id: call.id,
        artifact: call.artifact,
        image: call.image,
        buildId: call.buildId,
        version: call.version,
        input: call.input,
        returned: call.returned,
        output: call.returned.output,
        qualification: call.qualification.status,
        qualificationDetail: {
            expected: call.qualification.expected,
            differences: call.qualification.differences,
            resolved: call.qualification.resolved,
            fileOffset: call.qualification.fileOffset,
        },
        witnessVerdict: witness.verdict,
        witnessReason: witness.reason,
        conclusion: witness.conclusion,
        coverage: witness.coverage,
        touchedFields: witness.touchedFields,
        touchedRanges: witness.touchedRanges,
        restored: witness.restored,
        mapsPerms: witness.guard.mapsPerms,
        writeEvents: witness.writeEvents.length,
        protectionEvents: witness.protectionEvents.length,
        gaps: witness.gaps,
        codeSites: witness.writeEvents.map((event) => ({
            seq: event.seq,
            offset: event.offset,
            field: event.field,
            after: event.afterValues,
            site: siteSummary(event.rip),
        })),
        protectionSites: witness.protectionEvents.map((event) => ({
            seq: event.seq,
            offset: event.offset,
            prot: event.prot,
            site: siteSummary(event.caller),
        })),
        witnessBytes: call.witnessBytes,
    };
}

export async function runWitnessFile(storeDir, planFile, settings = {}) {
    const plan = await readWitnessPlan(planFile);
    const run = await captureWitnessRun(plan, settings);
    const session = attestWitness({ plan, run });
    const ledger = new WitnessLedger(storeDir);
    const put = await ledger.put(session, run.artifacts);
    return {
        id: session.id,
        name: session.name,
        plan: plan.name,
        stored: !put.reusedSession,
        reusedSession: put.reusedSession,
        store: ledger.root,
        budgetLimitBytes: 16 * 1024,
        calls: session.calls.map(summarizeCall),
    };
}

export async function showWitness(storeDir, id, callId) {
    const ledger = new WitnessLedger(storeDir);
    const { session } = await ledger.read(id);
    if (callId) {
        const call = session.calls.find((item) => item.id === callId);
        need(call, 'not-found', '没有相应的见证调用。', { callId });
        return { verified: true, id: session.id, name: session.name, call };
    }
    return { verified: true, id: session.id, name: session.name,
        runtime: session.runtime, images: session.images,
        calls: session.calls.map(summarizeCall) };
}
