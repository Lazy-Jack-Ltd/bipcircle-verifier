/**
 * sealTenant.js — VERIFIERFIX2 B5 (REQ-VFIX2-004, D-NEW-VERIFIERFIX2). Every witness seal's SIGNED tenantId must be
 * the BIPCircle tenant this verification is pinned to.
 *
 * The witness file's own tenantId is not signed, and one bank service key may sign for several deployments. Before
 * this check a seal the shared key signed for tenant B could sit in tenant A's witness and count toward A's reserve
 * as long as the witness header said A. The canonical bytes always carry tenantId (canonical.js requires it), so a
 * seal without one, or with another, is FAIL. Runs after the signature stage, so the bytes read here are the bytes
 * whose signature was checked. Skipped only in unsafe-override mode, which pins no tenant and can never PASS.
 */

'use strict';

function signedTenantOf(seal) {
  try {
    const payload = JSON.parse(Buffer.from(seal.canonicalInput, 'base64').toString('utf8'));
    return typeof payload.tenantId === 'string' ? payload.tenantId : null;
  } catch {
    return null;
  }
}

/** Writes result.stages.sealTenant and one failure per seal whose signed tenant is not `expectedTenantId`. */
export function checkSealTenants(result, seals, expectedTenantId) {
  if (!expectedTenantId) return;
  const wrong = [];
  for (const seal of seals || []) {
    const signed = signedTenantOf(seal);
    if (signed !== expectedTenantId) wrong.push({ eventId: seal.eventId, signedTenantId: signed });
  }
  result.stages.sealTenant = { ok: wrong.length === 0, expected: expectedTenantId, sealsChecked: (seals || []).length };
  for (const w of wrong) {
    result.failures.push({
      stage: 'sealTenant',
      reason: `SEAL_TENANT_MISMATCH: seal ${w.eventId} is signed for tenant ${JSON.stringify(w.signedTenantId)}, but this verification is pinned to BIPCircle tenant '${expectedTenantId}'. A seal signed for another tenant cannot back this tenant's supply.`,
    });
  }
}
