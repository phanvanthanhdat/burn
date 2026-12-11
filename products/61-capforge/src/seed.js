'use strict';

const {
  generateApiKey,
  hashPin,
  normalizeSlug,
  randomId,
} = require('./security');
const {
  createShareClass,
  configureOptionPool,
  createStakeholder,
  record409aValuation,
  issueStock,
  grantOptions,
} = require('./equity-engine');
const { registerConvertible } = require('./modeling-engine');
const { proposeBoardConsent, voteBoardConsent } = require('./governance-engine');
const { storeVaultArtifact } = require('./vault-engine');
const { runRadarSweep } = require('./radar-engine');

function seedCapForgeDemo(store) {
  if (store.loadedFromDisk && store.state.shareClasses.length > 0 && store.state.apiKeys.length > 0) {
    return { seeded: false, credentials: null };
  }

  // Mint deterministic demo API keys for all 6 RBAC roles
  const roles = ['admin', 'founder', 'cfo', 'legal', 'board_member', 'observer'];
  const credentials = {};
  for (const role of roles) {
    const keyObj = generateApiKey(role);
    const id = randomId('key', 5);
    store.state.apiKeys.push({
      id,
      role,
      name: `Demo ${role.toUpperCase()} Key`,
      keyPrefix: keyObj.keyPrefix,
      keyHash: keyObj.keyHash,
      active: true,
      createdAt: new Date().toISOString(),
    });
    credentials[role] = keyObj.rawKey;
  }

  const actor = 'bootstrap:admin';

  // 1. Share Classes
  const commonCls = createShareClass(store, {
    id: 'cls_common',
    name: 'Common Stock',
    symbol: 'COM',
    type: 'common',
    authorizedShares: 15000000,
    parValueMicros: 100,
    originalIssuePriceCents: 1,
    votingMultiplierBps: 10000,
  }, actor);

  const seedPref = createShareClass(store, {
    id: 'cls_seed_pref',
    name: 'Series Seed Preferred',
    symbol: 'SEED',
    type: 'preferred',
    authorizedShares: 3000000,
    parValueMicros: 100,
    originalIssuePriceCents: 120, // $1.20/share
    liquidationMultipleBps: 10000, // 1.0x
    participating: false,
    seniorityRank: 1,
    conversionRatioBps: 10000,
    antiDilution: 'broad_weighted_average',
  }, actor);

  // 2. Option Pool (2,000,000 shares reserved under Common)
  configureOptionPool(store, {
    planName: '2026 Equity Incentive Plan',
    shareClassId: commonCls.id,
    authorizedPoolShares: 2000000,
  }, actor);

  // 3. Stakeholders
  const founderCeo = createStakeholder(store, {
    id: 'sh_founder_ceo',
    name: 'Elena Vance',
    email: 'elena@aetherstack.io',
    stakeholderType: 'founder',
    title: 'Co-Founder & CEO',
    taxJurisdiction: 'US',
    accreditedInvestor: true,
  }, actor);

  const founderCto = createStakeholder(store, {
    id: 'sh_founder_cto',
    name: 'Marcus Chen',
    email: 'marcus@aetherstack.io',
    stakeholderType: 'founder',
    title: 'Co-Founder & CTO',
    taxJurisdiction: 'US',
    accreditedInvestor: true,
  }, actor);

  const staffEng = createStakeholder(store, {
    id: 'sh_emp_eng',
    name: 'Priya Nair',
    email: 'priya@aetherstack.io',
    stakeholderType: 'employee',
    title: 'Founding Staff Engineer',
    taxJurisdiction: 'US',
    accreditedInvestor: false,
  }, actor);

  const seedFund = createStakeholder(store, {
    id: 'sh_inv_seed',
    name: 'Northstar Seed Ventures LP',
    email: 'ops@northstarseed.vc',
    stakeholderType: 'investor',
    title: 'Lead Seed Investor',
    taxJurisdiction: 'US',
    accreditedInvestor: true,
  }, actor);

  const angelSafe = createStakeholder(store, {
    id: 'sh_inv_safe',
    name: 'Horizon Frontier Syndicate',
    email: 'deals@horizonfrontier.vc',
    stakeholderType: 'investor',
    title: 'Bridge SAFE Investor',
    taxJurisdiction: 'SG',
    accreditedInvestor: true,
  }, actor);

  // 4. Adopted Board Consent for 409A & Initial Grants
  const consent1 = proposeBoardConsent(store, {
    title: 'Approve 2026 Independent 409A Valuation & Founding Equity Plan',
    category: 'valuation_409a_approval',
    directors: ['elena@aetherstack.io', 'marcus@aetherstack.io', 'partner@northstarseed.vc'],
    quorumRule: 'unanimous',
    resolutionText: 'RESOLVED, that the Board hereby approves the $0.42/share 409A FMV and the 2026 Equity Incentive Plan grants.',
  }, 'legal:counsel');
  voteBoardConsent(store, consent1.id, { directorId: 'elena@aetherstack.io', vote: 'approve' }, 'elena@aetherstack.io');
  voteBoardConsent(store, consent1.id, { directorId: 'marcus@aetherstack.io', vote: 'approve' }, 'marcus@aetherstack.io');
  voteBoardConsent(store, consent1.id, { directorId: 'partner@northstarseed.vc', vote: 'approve' }, 'partner@northstarseed.vc');

  // 5. Active Safe-Harbor 409A Valuation ($0.42/share, valid 12 months)
  const now = new Date();
  const sixtyDaysAgo = new Date(now.getTime() - 60 * 24 * 3600 * 1000).toISOString();
  const threeHundredDaysAhead = new Date(now.getTime() + 300 * 24 * 3600 * 1000).toISOString();
  const val409a = record409aValuation(store, {
    provider: 'Carta-Independent Valuation Partners LLP',
    valuationDate: sixtyDaysAgo,
    effectiveDate: sixtyDaysAgo,
    expiresAt: threeHundredDaysAhead,
    fmvPerShareCents: 42, // $0.42
    enterpriseValueCents: 1450000000, // $14.5M
    methodology: 'opm_backsolve',
    boardConsentId: consent1.id,
  }, actor);

  // 6. Issue Stock Certificates (Founders + Series Seed)
  const eighteenMonthsAgo = new Date(now.getTime() - 550 * 24 * 3600 * 1000).toISOString();
  issueStock(store, {
    stakeholderId: founderCeo.id,
    shareClassId: commonCls.id,
    shares: 4000000,
    pricePerShareCents: 1,
    issueDate: eighteenMonthsAgo,
    restrictedVesting: true,
    section83bFiled: true,
    boardConsentId: consent1.id,
  }, actor);

  issueStock(store, {
    stakeholderId: founderCto.id,
    shareClassId: commonCls.id,
    shares: 4000000,
    pricePerShareCents: 1,
    issueDate: eighteenMonthsAgo,
    restrictedVesting: true,
    section83bFiled: true,
    boardConsentId: consent1.id,
  }, actor);

  issueStock(store, {
    stakeholderId: seedFund.id,
    shareClassId: seedPref.id,
    shares: 2000000,
    pricePerShareCents: 120, // $2.4M Seed Round
    issueDate: eighteenMonthsAgo,
    restrictedVesting: false,
    section83bFiled: false,
    boardConsentId: consent1.id,
  }, actor);

  // 7. Grant Employee Options (48-month vesting, 12-month cliff, started 18 months ago -> vested past cliff!)
  grantOptions(store, {
    stakeholderId: staffEng.id,
    grantType: 'iso',
    totalShares: 400000,
    strikePriceCents: 42, // Matches active 409A FMV
    grantDate: sixtyDaysAgo,
    vestingStartDate: eighteenMonthsAgo,
    cliffMonths: 12,
    totalMonths: 48,
    vestingFrequency: 'monthly',
    acceleration: 'double_trigger',
    postTerminationExerciseDays: 90,
    boardConsentId: consent1.id,
  }, actor);

  // 8. Register YC Post-Money SAFE ($1.0M at $15M post-money cap, 20% discount)
  registerConvertible(store, {
    name: '2026 Bridge Post-Money SAFE — Horizon Frontier',
    stakeholderId: angelSafe.id,
    instrumentType: 'post_money_safe',
    principalCents: 100000000, // $1,000,000
    valuationCapCents: 1500000000, // $15,000,000
    discountBps: 2000, // 20%
    issueDate: sixtyDaysAgo,
    proRataRights: true,
    boardConsentId: consent1.id,
  }, actor);

  // 9. Store Encrypted 409A Valuation Report in AES-256-GCM Vault
  storeVaultArtifact(store, {
    title: '2026 Independent 409A Valuation Report (OPM Backsolve)',
    docType: 'valuation_409a',
    stakeholderId: null,
    content: JSON.stringify({
      valuationId: val409a.id,
      fmvPerShareCents: 42,
      conclusion: 'IRC §409A Safe Harbor Compliant',
    }),
    actor,
  });

  // 10. Provision Zero-Leakage Stakeholder Equity Portal for Priya Nair (PIN: 610409)
  const portalSlug = normalizeSlug('priya-nair-equity');
  store.state.portals.push({
    id: randomId('prt', 5),
    slug: portalSlug,
    stakeholderId: staffEng.id,
    title: 'Priya Nair — Personal Equity & Vesting Portal',
    pinHash: hashPin('610409'),
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: actor,
  });

  // 11. Initial Radar Sweep & CFPS1 Posture Certificate
  runRadarSweep(store, { actor });

  store.save();
  return {
    seeded: true,
    credentials,
    demoPortal: { slug: portalSlug, pin: '610409', stakeholderId: staffEng.id },
  };
}

module.exports = { seedCapForgeDemo };
