import { createHash, createPublicKey, verify } from 'node:crypto';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const nonempty = s => typeof s === 'string' && s.trim() !== '';
const exact = (a,b) => Array.isArray(a) && a.length === b.length && new Set(a).size === a.length && b.every(x => a.includes(x));
const REQUIRED = ['scope','execution','verification','readback','final-review'];
const ROLES = ['scientific-or-domain-review','administrative-review','final-controller'];

// Trusted policy and expected task/revision come from the controller, NOT the candidate.
// This function never deploys or executes candidate bytes.
export function decide({artifact, manifestBytes, approvals, trustedPolicy}) {
  const deny = reason => ({decision:'DENY', reason});
  try {
    if (!Buffer.isBuffer(artifact) || !Buffer.isBuffer(manifestBytes) || !trustedPolicy || !Array.isArray(approvals)) return deny('Missing inputs');
    if (trustedPolicy.version !== 1 || !nonempty(trustedPolicy.task) || !hex(trustedPolicy.expectedArtifact) || !nonempty(trustedPolicy.challenge)) return deny('Missing trusted task, revision or challenge');
    const inventory = trustedPolicy.obligations;
    if (!Array.isArray(inventory) || !inventory.every(nonempty) || new Set(inventory).size !== inventory.length || !REQUIRED.every(x=>inventory.includes(x))) return deny('Incomplete trusted inventory');
    const actualDigest = digest(artifact);
    if (actualDigest !== trustedPolicy.expectedArtifact) return deny('Artifact differs from controller-pinned revision');
    const manifest = JSON.parse(manifestBytes.toString('utf8'));
    if (manifest.version !== 1 || manifest.task !== trustedPolicy.task || manifest.challenge !== trustedPolicy.challenge || manifest.artifact !== actualDigest) return deny('Stale or wrong manifest');
    if (!Array.isArray(manifest.obligations) || !exact(manifest.obligations.map(x=>x.id), inventory) || !manifest.obligations.every(x=>x.status==='verified' && hex(x.evidenceDigest))) return deny('Incomplete obligations or missing evidence digests');
    if (!Array.isArray(manifest.findings) || !exact(manifest.findings.map(x=>x.id), trustedPolicy.findings || []) || !manifest.findings.every(x=>x.status==='closed' && hex(x.retestDigest) && nonempty(x.repair))) return deny('Unresolved, missing or unverified findings');
    if (manifest.blocker !== false || manifest.requiredInput !== false) return deny('Blocker or required input remains');
    if (!exact(approvals.map(x=>x.role), ROLES)) return deny('Missing or duplicate authority approvals');
    const keys = ROLES.map(role=>createPublicKey(trustedPolicy.keys[role]));
    if (keys.some(k=>k.asymmetricKeyType!=='ed25519') || new Set(keys.map(k=>k.export({type:'spki',format:'der'}).toString('hex'))).size!==ROLES.length) return deny('Authorities must use distinct Ed25519 keys');
    for (const [i,role] of ROLES.entries()) {
      const approval = approvals.find(x=>x.role===role);
      if (!nonempty(approval.signature) || !verify(null,manifestBytes,keys[i],Buffer.from(approval.signature,'base64'))) return deny('Invalid signature: '+role);
    }
    return {decision:'ELIGIBLE', artifact:actualDigest, manifest:digest(manifestBytes), task:manifest.task, challenge:manifest.challenge};
  } catch {return deny('Malformed input or unavailable trust configuration');}
}
