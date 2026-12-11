export interface PqcForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
}

export interface CertificateVerifyResult {
  valid: boolean;
  certType?: string;
  kid?: string;
  jti?: string;
  payload?: Record<string, unknown>;
  error?: string;
}

export interface MoscaInput {
  dataShelfLifeYears?: number;
  migrationLeadYears?: number;
  crqcHorizonYears?: number;
  currentPrimitive?: string;
  annualTurnoverUsd?: number;
  recordsAtRisk?: number;
}

export interface ReleaseGateInput {
  keyExchange?: string;
  symmetricCipher?: string;
  hashAlgorithm?: string;
  signatureAlgorithm?: string;
  tlsMinVersion?: string;
  hndlUrgent?: boolean;
  cnsa20Mode?: boolean;
  strictGrover256?: boolean;
  hsmModuleId?: string;
  hsmPqcFirmwareVerified?: boolean;
  sp80090bEntropyHealthy?: boolean;
  downgradeProtectionEnabled?: boolean;
  pqcMtuTested?: boolean;
  hardcodedCryptoOids?: boolean;
  policyDrivenCryptoAgility?: boolean;
  emergencyAlgorithmSwapHours?: number;
}

export interface ArtifactGateInput {
  artifactName: string;
  version: string;
  signatureAlgorithm: string;
  digestAlgorithm?: string;
  shaDigest: string;
  cbomIncluded: boolean;
  criticalCves?: number;
  cisaKevCount?: number;
  canaryPercent?: number;
  rollbackVerified: boolean;
  cnsa20Mode?: boolean;
}

export declare function verifyCertificate(
  token: string,
  keyRecordsOrJwks: unknown,
  options?: { expectedPrefix?: string; revokedJtis?: string[] }
): CertificateVerifyResult;

export declare class PqcForgeClient {
  baseUrl: string;
  apiKey: string;
  timeoutMs: number;
  constructor(options?: PqcForgeClientOptions);
  health(): Promise<Record<string, unknown>>;
  getJwks(): Promise<{ keys: Array<Record<string, unknown>> }>;
  getSummary(): Promise<Record<string, unknown>>;
  validateOid(oid: string): Promise<Record<string, unknown>>;
  validateFips140(moduleId: string): Promise<Record<string, unknown>>;
  validateLei(lei: string): Promise<Record<string, unknown>>;
  validateCbomRef(cbomRef: string): Promise<Record<string, unknown>>;
  inspectX509(pem: string): Promise<Record<string, unknown>>;
  listProfiles(): Promise<{ profiles: Array<Record<string, unknown>> }>;
  createProfile(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  getCbom(profileId: string): Promise<Record<string, unknown>>;
  addCbomAsset(profileId: string, asset: Record<string, unknown>): Promise<Record<string, unknown>>;
  analyzeCbom(cbom: Record<string, unknown>): Promise<Record<string, unknown>>;
  evaluateMosca(profileId: string, payload: MoscaInput): Promise<Record<string, unknown>>;
  evaluateReleaseGate(profileId: string, payload: ReleaseGateInput): Promise<Record<string, unknown>>;
  evaluateArtifactGate(profileId: string, payload: ArtifactGateInput): Promise<Record<string, unknown>>;
  setReleaseFreeze(profileId: string, active: boolean, reason?: string): Promise<Record<string, unknown>>;
  getControls(profileId: string): Promise<Record<string, unknown>>;
  updateControl(profileId: string, controlId: string, patch: Record<string, unknown>): Promise<Record<string, unknown>>;
  issueWaiver(profileId: string, payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  assessVendor(profileId: string, payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  logIncident(profileId: string, payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  generateAuditPack(profileId: string): Promise<Record<string, unknown>>;
  sealVaultArtifact(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  decryptVaultArtifact(artifactId: string): Promise<Record<string, unknown>>;
  setVaultLegalHold(artifactId: string, legalHold: boolean): Promise<Record<string, unknown>>;
  rotateVaultKek(): Promise<Record<string, unknown>>;
  shredVaultArtifact(artifactId: string, totpCode: string): Promise<Record<string, unknown>>;
  issuePortalToken(profileId: string, payload?: Record<string, unknown>): Promise<Record<string, unknown>>;
  revokePortalToken(jti: string): Promise<Record<string, unknown>>;
  getPortalView(token: string, pin?: string): Promise<Record<string, unknown>>;
  verifyAuditChain(): Promise<{ valid: boolean; count: number; headHash?: string }>;
  verifyCertificateOnline(token: string, expectedPrefix?: string): Promise<CertificateVerifyResult>;
  static verifyCertificateOffline(
    token: string,
    jwks: unknown,
    options?: { expectedPrefix?: string; revokedJtis?: string[] }
  ): CertificateVerifyResult;
}

export default PqcForgeClient;
