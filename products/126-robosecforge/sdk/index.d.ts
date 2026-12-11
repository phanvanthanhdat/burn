export type RobotRegion =
  | 'EU_MACHINERY_2023_1230'
  | 'US_OSHA_ANSI_R15_06'
  | 'UK_UKCA_SMSR_2008'
  | 'JP_JIS_B8433_ISO10218'
  | 'GLOBAL_ISO10218_2025_MULTI';

export type RobotDomain =
  | 'AUTOMOTIVE_WELDING_CELL'
  | 'COLLABORATIVE_COBOT_ASSEMBLY'
  | 'WAREHOUSE_AMR_AGV_FLEET'
  | 'SEMICONDUCTOR_CLEANROOM_ROBOT'
  | 'PHARMA_ASEPTIC_PALLETIZING'
  | 'HUMANOID_AI_ACTUATED_WORKCELL';

export type SafetyTier = 'PL_E_SIL_3' | 'PL_D_SIL_2' | 'PL_C_SIL_1' | 'ANNEX_I_PART_A_AI_ML';

export type Iso15066BodyRegion =
  | 'SKULL_FOREHEAD'
  | 'FACE'
  | 'NECK'
  | 'BACK_SHOULDERS'
  | 'CHEST'
  | 'ABDOMEN'
  | 'PELVIS'
  | 'UPPER_ARMS'
  | 'FOREARMS'
  | 'HANDS_FINGERS'
  | 'THIGHS'
  | 'LOWER_LEGS';

export type CertificatePrefix =
  | 'RBCE1'
  | 'RBPL1'
  | 'RBAU1'
  | 'RBFW1'
  | 'RBIN1'
  | 'RBVN1'
  | 'RBWA1'
  | 'RBPR1';

export interface RoboSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
}

export interface ApiResponse<T = Record<string, unknown>> {
  status: number;
  ok: boolean;
  json: T;
  raw: string;
}

export interface Ed25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  alg: 'EdDSA';
  use: 'sig';
  kid: string;
  x: string;
  status?: 'ACTIVE' | 'PREVIOUS' | 'RETIRED';
}

export interface JwksDocument {
  keys: Ed25519Jwk[];
}

export interface CertificateVerificationResult<P = Record<string, unknown>> {
  valid: boolean;
  reason?: string;
  prefix?: string;
  header?: { alg: string; typ: string; kid: string };
  payload?: P;
}

export interface SafetyEnvelopeInput {
  bodyRegion?: Iso15066BodyRegion;
  contactMode?: 'QUASI_STATIC' | 'TRANSIENT';
  safetyTier?: SafetyTier;
  humanApproachSpeedMmSec?: number;
  robotSpeedMmSec?: number;
  systemReactionTimeMs?: number;
  robotStoppingTimeMs?: number;
  robotBrakingDistanceMm?: number;
  intrusionDistanceMm?: number;
  sensorUncertaintyMm?: number;
  robotPositionUncertaintyMm?: number;
  actualSeparationMm?: number;
  measuredContactForceN?: number;
  measuredContactPressureNcm2?: number;
  collaborativeReducedSpeedMode?: boolean;
  safetyPlcPfhd?: number;
}

export interface SafetyEnvelopeResult {
  standard: string;
  compliant: boolean;
  ssm: {
    humanTravelMm: number;
    robotReactionTravelMm: number;
    robotBrakingDistanceMm: number;
    intrusionDistanceMm: number;
    uncertaintyTotalMm: number;
    minProtectiveSeparationMm: number;
    actualSeparationMm: number;
    marginMm: number;
    compliant: boolean;
  };
  pfl: {
    bodyRegion: Iso15066BodyRegion;
    bodyRegionLabel: string;
    contactMode: 'QUASI_STATIC' | 'TRANSIENT';
    measuredForceN: number;
    maxAllowedForceN: number;
    forceCompliant: boolean;
    measuredPressureNcm2: number;
    maxAllowedPressureNcm2: number;
    pressureCompliant: boolean;
    robotSpeedMmSec: number;
    reducedSpeedCeilingMmSec: number;
    reducedSpeedCompliant: boolean;
  };
  functionalSafety: {
    safetyTier: SafetyTier;
    pfhd: number;
    achievedPl: string;
    achievedSil: number;
    requiredPl: string;
    requiredSil: number;
    compliant: boolean;
  };
  errors: string[];
  warnings: string[];
  calculatedAt: string;
}

export interface ValidationResult {
  valid: boolean;
  value: string;
  reason?: string;
  [key: string]: unknown;
}

export interface RequireRobotCellClearedOptions extends RoboSecForgeClientOptions {
  client?: RoboSecForgeClient;
  cellId?: string;
  getCellId?: (req: Record<string, unknown>) => string | undefined;
}

export interface WebhookMiddlewareOptions {
  secret?: string;
  secrets?: string[];
  maxSkewSeconds?: number;
}

export class RoboSecForgeClient {
  baseUrl: string;
  apiKey: string;

  constructor(options?: RoboSecForgeClientOptions);
  request<T = Record<string, unknown>>(method: string, route: string, body?: unknown): Promise<ApiResponse<T>>;
  getHealth(): Promise<ApiResponse>;
  getLivez(): Promise<ApiResponse>;
  getReadyz(): Promise<ApiResponse>;
  getOpenApi(): Promise<ApiResponse>;
  getOverview(): Promise<ApiResponse>;
  getJwks(): Promise<ApiResponse<JwksDocument>>;
  calculateSafetyEnvelope(payload: SafetyEnvelopeInput): Promise<ApiResponse<SafetyEnvelopeResult>>;
  listCells(): Promise<ApiResponse>;
  createCell(payload: Record<string, unknown>): Promise<ApiResponse>;
  certifyCell(cellId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<ApiResponse>;
  checkCellGate(cellId: string): Promise<ApiResponse>;
  listControls(cellId?: string): Promise<ApiResponse>;
  updateControl(controlId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listSafetyAssets(cellId?: string): Promise<ApiResponse>;
  createSafetyAsset(payload: Record<string, unknown>): Promise<ApiResponse>;
  approveSafetyAsset(assetId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listAudits(cellId?: string): Promise<ApiResponse>;
  createAudit(payload: Record<string, unknown>): Promise<ApiResponse>;
  approveAudit(auditId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listFirmwareReleases(cellId?: string): Promise<ApiResponse>;
  createFirmwareRelease(payload: Record<string, unknown>): Promise<ApiResponse>;
  approveFirmwareRelease(releaseId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listIncidents(cellId?: string): Promise<ApiResponse>;
  openIncident(payload: Record<string, unknown>): Promise<ApiResponse>;
  closeIncident(incidentId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listVendors(cellId?: string): Promise<ApiResponse>;
  createVendor(payload: Record<string, unknown>): Promise<ApiResponse>;
  approveVendor(vendorId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  listWaivers(): Promise<ApiResponse>;
  requestWaiver(payload: Record<string, unknown>): Promise<ApiResponse>;
  approveWaiver(waiverId: string, payload: Record<string, unknown>): Promise<ApiResponse>;
  setGlobalFreeze(freeze: boolean, reason?: string): Promise<ApiResponse>;
  runRadar(): Promise<ApiResponse>;
  rotateSigningKey(): Promise<ApiResponse>;
  listApiKeys(): Promise<ApiResponse>;
  createApiKey(payload: { name: string; role: string; regionScope?: string; esigPin?: string }): Promise<ApiResponse>;
  revokeApiKey(keyId: string): Promise<ApiResponse>;
  listVault(): Promise<ApiResponse>;
  sealVaultDocument(payload: Record<string, unknown>): Promise<ApiResponse>;
  decryptVaultDocument(recordId: string): Promise<ApiResponse>;
  rotateVaultKek(): Promise<ApiResponse>;
  setVaultLegalHold(recordId: string, hold: boolean, reason?: string): Promise<ApiResponse>;
  shredVaultDocument(recordId: string, options?: { overrideRetention?: boolean }): Promise<ApiResponse>;
  listPortalInvites(): Promise<ApiResponse>;
  createPortalInvite(payload: Record<string, unknown>): Promise<ApiResponse>;
  revokePortalJti(jti: string): Promise<ApiResponse>;
  listWebhooks(): Promise<ApiResponse>;
  createWebhook(payload: Record<string, unknown>): Promise<ApiResponse>;
  rotateWebhookSecret(webhookId: string): Promise<ApiResponse>;
  replayWebhookDelivery(deliveryId: string): Promise<ApiResponse>;
  getAuditLog(): Promise<ApiResponse>;
  getDossier(cellId?: string): Promise<ApiResponse>;
  getDossierHtml(cellId?: string): Promise<ApiResponse<string>>;
}

export const ISO15066_BODY_LIMITS: Record<
  Iso15066BodyRegion,
  {
    label: string;
    quasiStaticForceN: number;
    transientForceN: number;
    quasiStaticPressureNcm2: number;
    transientPressureNcm2: number;
  }
>;

export function verifyCertificateWithJwks(
  token: string,
  expectedPrefix: CertificatePrefix | string | null,
  jwks: JwksDocument | Ed25519Jwk[]
): CertificateVerificationResult;
export function verifyCellCeDocCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifySafetyPlcCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifySafetyAuditCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifyFirmwareReleaseCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifyIncidentClosureCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifyRobotVendorCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifyMachineryWaiverCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;
export function verifyPostureRadarCert(token: string, jwks: JwksDocument | Ed25519Jwk[]): CertificateVerificationResult;

export function requireRobotCellCleared(
  options?: RequireRobotCellClearedOptions
): (req: Record<string, unknown>, res: Record<string, unknown>, next: () => void) => Promise<void>;

export function roboSecForgeWebhookMiddleware(
  options?: WebhookMiddlewareOptions
): (req: Record<string, unknown>, res: Record<string, unknown>, next: () => void) => void;

export function validateRobotCellId(raw: string): ValidationResult;
export function validateNotifiedBodyId(raw: string): ValidationResult;
export function validateSafetyPlcId(raw: string): ValidationResult;
export function calculateRoboticsSafetyEnvelope(input?: SafetyEnvelopeInput): SafetyEnvelopeResult;
