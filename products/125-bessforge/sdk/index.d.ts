export interface BESSForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
}

export interface BESSForgeResponse<T = any> {
  status: number;
  ok: boolean;
  headers: Headers;
  json: T;
  raw: string;
}

export interface ValidationResult {
  valid: boolean;
  value: string;
  reason?: string;
  [key: string]: unknown;
}

export interface Nfpa855CalculationInput {
  chemistryTier?: string;
  installationType?: 'OUTDOOR_REMOTE' | 'OUTDOOR_NEAR_EXPOSURE' | 'INDOOR_DEDICATED';
  bessRegion?: string;
  unitEnergyKwh?: number;
  unitCount?: number;
  ul9540aLargeScaleTested?: boolean;
  containerVolumeCuFt?: number;
  proposedSeparationFt?: number;
  exposureDistanceFt?: number;
  voltagePu?: number;
  nominalFrequencyHz?: 50 | 60;
  frequencyHz?: number;
}

export interface Nfpa855EngineeringProfile {
  chemistryTier: string;
  installationType: string;
  offGasHazardProfile: string;
  totalSiteEnergyMwh: number;
  exceeds600KwhThreshold: boolean;
  largeScaleFireTestRequired: boolean;
  ul9540aLargeScaleTested: boolean;
  minContainerSeparationFt: number;
  minExposureDistanceFt: number;
  maxOffGasTripLflPct: number;
  recommendedAlarmLflPct: number;
  requiredExhaustCfm: number;
  recommendedVentAreaSqFt: number;
  recommendedWaterFlowGpm: number;
  twoHourWaterReserveGallons: number;
  ieee1547CategoryIII: {
    nominalFrequencyHz: number;
    standard: string;
    voltagePu: number;
    frequencyHz: number;
    rideThroughZone: 'CONTINUOUS_OPERATION' | 'MANDATORY_RIDE_THROUGH' | 'MUST_TRIP';
    voltagePass: boolean;
    frequencyPass: boolean;
    compliant: boolean;
  };
  compliant: boolean;
  findings: string[];
}

export interface CertificateVerificationResult {
  valid: boolean;
  prefix?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  reason?: string;
}

export class BESSForgeClient {
  baseUrl: string;
  apiKey: string;
  timeoutMs: number;
  constructor(options?: BESSForgeClientOptions);
  request<T = any>(method: string, route: string, body?: unknown, extraHeaders?: Record<string, string>): Promise<BESSForgeResponse<T>>;
  getHealth(): Promise<BESSForgeResponse>;
  getLivez(): Promise<BESSForgeResponse>;
  getReadyz(): Promise<BESSForgeResponse>;
  getOpenApi(): Promise<BESSForgeResponse>;
  getPublicPosture(): Promise<BESSForgeResponse>;
  getMetrics(): Promise<BESSForgeResponse>;
  getOverview(): Promise<BESSForgeResponse>;
  getJwks(): Promise<BESSForgeResponse>;
  listSites(): Promise<BESSForgeResponse>;
  createSite(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  certifySite(siteId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  checkSiteGate(siteId: string): Promise<BESSForgeResponse>;
  quarantineSite(siteId: string, payload?: Record<string, unknown>): Promise<BESSForgeResponse>;
  releaseSiteQuarantine(siteId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  calculateNfpa855(payload: Nfpa855CalculationInput): Promise<BESSForgeResponse<Nfpa855EngineeringProfile>>;
  listControls(siteId?: string): Promise<BESSForgeResponse>;
  updateControl(controlId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listBessUnits(siteId?: string): Promise<BESSForgeResponse>;
  createBessUnit(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  approveBessUnit(unitId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listAudits(siteId?: string): Promise<BESSForgeResponse>;
  createAudit(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  approveAudit(auditId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listFirmwareInterlocks(siteId?: string): Promise<BESSForgeResponse>;
  createFirmwareInterlock(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  approveFirmwareInterlock(recordId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listIncidents(siteId?: string): Promise<BESSForgeResponse>;
  createIncident(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  closeIncident(incidentId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listVendors(siteId?: string): Promise<BESSForgeResponse>;
  createVendor(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  approveVendor(vendorId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  listWaivers(): Promise<BESSForgeResponse>;
  createWaiver(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  approveWaiver(waiverId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  freezeGlobal(reason?: string): Promise<BESSForgeResponse>;
  unfreezeGlobal(): Promise<BESSForgeResponse>;
  runRadar(force?: boolean): Promise<BESSForgeResponse>;
  rotateSigningKey(): Promise<BESSForgeResponse>;
  listVault(siteId?: string): Promise<BESSForgeResponse>;
  storeVault(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  decryptVault(recordId: string): Promise<BESSForgeResponse>;
  rotateVaultKek(): Promise<BESSForgeResponse>;
  setVaultLegalHold(recordId: string, legalHold: boolean, reason?: string): Promise<BESSForgeResponse>;
  shredVault(recordId: string, overrideRetention?: boolean): Promise<BESSForgeResponse>;
  listPortalInvites(): Promise<BESSForgeResponse>;
  createPortalInvite(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  revokePortalInvite(inviteId: string): Promise<BESSForgeResponse>;
  revokePortalJti(jti: string): Promise<BESSForgeResponse>;
  portalAuth(inviteId: string, pin: string): Promise<BESSForgeResponse>;
  portalView(portalToken: string): Promise<BESSForgeResponse>;
  listWebhooks(): Promise<BESSForgeResponse>;
  createWebhook(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  updateWebhook(webhookId: string, payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  deleteWebhook(webhookId: string): Promise<BESSForgeResponse>;
  rotateWebhookSecret(webhookId: string, graceSeconds?: number): Promise<BESSForgeResponse>;
  replayWebhookDelivery(deliveryId: string): Promise<BESSForgeResponse>;
  listApiKeys(): Promise<BESSForgeResponse>;
  createApiKey(payload: Record<string, unknown>): Promise<BESSForgeResponse>;
  revokeApiKey(keyId: string): Promise<BESSForgeResponse>;
  getDossier(siteId?: string | null): Promise<BESSForgeResponse>;
  getDossierHtml(siteId?: string | null): Promise<BESSForgeResponse>;
  exportCsv(kind: 'sites' | 'units' | 'bess-units' | 'firmware' | 'firmware-interlocks' | 'incidents', siteId?: string): Promise<BESSForgeResponse>;
  getAuditLog(): Promise<BESSForgeResponse>;
  verifyAuditChain(): Promise<BESSForgeResponse>;
  verifyCertificate(token: string, prefix?: string | null): Promise<BESSForgeResponse<CertificateVerificationResult>>;
}

export function verifyCertificateWithJwks(token: string, expectedPrefix: string | null, jwks: unknown): CertificateVerificationResult;
export function verifySiteCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyBessUnitCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyBessAuditCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyFirmwareInterlockCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyIncidentClosureCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyBessVendorCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyBessWaiverCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyPostureRadarCert(token: string, jwks: unknown): CertificateVerificationResult;
export function verifyQuarantineReleaseCert(token: string, jwks: unknown): CertificateVerificationResult;
export function requireBessSiteCleared(options?: BESSForgeClientOptions & { client?: BESSForgeClient; siteId?: string; getSiteId?: (req: any) => string }): (req: any, res: any, next: () => void) => Promise<void>;
export function bessForgeWebhookMiddleware(options?: { secret?: string; secrets?: string[]; maxSkewSeconds?: number }): (req: any, res: any, next: () => void) => void;
export function validateUl9540aReportId(raw: string): ValidationResult;
export function validateInterconnectionId(raw: string): ValidationResult;
export function validateAhjPermitId(raw: string): ValidationResult;
export function calculateNfpa855EngineeringProfile(input?: Nfpa855CalculationInput): Nfpa855EngineeringProfile;
