export interface DCSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
  fetch?: typeof fetch;
}

export interface EedMetricsResult {
  reportingPeriod: string;
  installedItPowerKw: number;
  eedReportingMandatory: boolean;
  pueMilli: number;
  pueFormatted: string;
  pueTargetMilli: number;
  pueTargetFormatted: string;
  enefgPueCompliant: boolean;
  wueMlPerKwh: number;
  wueLitersPerKwhFormatted: string;
  refBps: number;
  refPercentFormatted: string;
  erfBps: number;
  erfPercentFormatted: string;
  enefgErfTargetBps: number;
  enefgErfCompliant: boolean;
  eedStatus: 'COMPLIANT' | 'PUE_EXCEEDANCE' | 'ERF_BELOW_MANDATE' | 'EXEMPT_BELOW_500KW';
  statutoryNonComplianceExposureEurCents: string;
}

export interface CertificateVerificationResult {
  valid: boolean;
  reason?: string;
  certType?: string;
  kid?: string;
  keyStatus?: string;
  issuedAt?: string;
  payload?: Record<string, unknown>;
  digestSha256?: string;
}

export interface WebhookVerificationResult {
  valid: boolean;
  reason?: string;
  matchedTimestamp?: number;
}

export class DCSecForgeClient {
  constructor(options?: DCSecForgeClientOptions);
  health(): Promise<Record<string, unknown>>;
  getJwks(): Promise<{ keys: Array<Record<string, unknown>> }>;
  getOverview(): Promise<Record<string, unknown>>;
  listFacilities(): Promise<{ facilities: Array<Record<string, unknown>> }>;
  registerFacility(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  certifyFacility(facilityId: string): Promise<Record<string, unknown>>;
  recordEedReport(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  registerSubsystem(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  certifySubsystem(subsystemId: string): Promise<Record<string, unknown>>;
  submitFirmwareRelease(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  approveFirmwareRelease(firmwareId: string): Promise<Record<string, unknown>>;
  setChangeFreeze(active: boolean, reason?: string): Promise<Record<string, unknown>>;
  logIncident(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  updateControl(facilityId: string, controlId: string, patch: Record<string, unknown>): Promise<Record<string, unknown>>;
  runRadarSweep(): Promise<Record<string, unknown>>;
  storeVaultEvidence(input: Record<string, unknown>): Promise<Record<string, unknown>>;
  decryptVaultEvidence(recordId: string): Promise<Record<string, unknown>>;
  rotateVaultKek(): Promise<Record<string, unknown>>;
  verifyCertificate(token: string): Promise<CertificateVerificationResult>;
  getPortalSummary(portalToken: string): Promise<Record<string, unknown>>;
}

export function verifyCertificateOffline(
  token: string,
  jwks: { keys: Array<Record<string, unknown>> }
): CertificateVerificationResult;

export function verifyWebhookSignature(
  rawBody: string,
  signatureHeader: string,
  timestampHeader: string | number,
  secrets: string | string[],
  maxSkewSeconds?: number
): WebhookVerificationResult;

export function validateEuEedFacilityId(rawId: string): { valid: boolean; normalized: string; reason?: string };
export function buildValidEedFacilityId(countryCode: string, year: number, serial6: string): string;
export function validatePeeringDbFacilityId(rawId: string): { valid: boolean; normalized: string; reason?: string };
export function validateBacnetDeviceInstance(instance: number): { valid: boolean; instance?: number; hex?: string; reason?: string };
export function computeEedSustainabilityMetrics(input: Record<string, unknown>, facility?: Record<string, unknown>): EedMetricsResult;
