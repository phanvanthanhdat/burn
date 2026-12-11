export interface SdkResponse<T = any> {
  status: number;
  ok: boolean;
  data: T;
}

export interface DroneSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
  role?: 'ADMIN' | 'UAS_CISO' | 'CHIEF_PILOT' | 'AVIONICS_ENGINEER' | 'COMPLIANCE_OFFICER' | 'AUDITOR';
}

export type CertificatePrefix =
  | 'UASC1'
  | 'UASG1'
  | 'UAFP1'
  | 'UAFW1'
  | 'UATL1'
  | 'UAIN1'
  | 'UAVN1'
  | 'UAWV1'
  | 'UAPA1'
  | 'UAPT1';

export interface VerifyOptions {
  expectedPrefix?: CertificatePrefix;
  revokedJtis?: string[];
}

export interface VerifyResult {
  valid: boolean;
  prefix?: string;
  header?: Record<string, any>;
  payload?: Record<string, any>;
  error?: string;
}

export declare class DroneSecForgeClient {
  baseUrl: string;
  apiKey: string;
  role: string;
  constructor(options?: DroneSecForgeClientOptions);
  health(): Promise<SdkResponse>;
  getJwks(): Promise<SdkResponse>;
  getOpenApi(): Promise<SdkResponse>;
  getBadge(): Promise<SdkResponse>;
  getOverview(): Promise<SdkResponse>;
  validateIdentifiers(payload: Record<string, any>): Promise<SdkResponse>;
  classifySora(payload: Record<string, any>): Promise<SdkResponse>;
  listFleets(): Promise<SdkResponse>;
  registerFleet(payload: Record<string, any>): Promise<SdkResponse>;
  certifyFleet(fleetId: string): Promise<SdkResponse>;
  listMissions(): Promise<SdkResponse>;
  authorizeMission(payload: Record<string, any>): Promise<SdkResponse>;
  listGates(): Promise<SdkResponse>;
  evaluatePreFlightGate(payload: Record<string, any>): Promise<SdkResponse>;
  listFirmware(): Promise<SdkResponse>;
  evaluateFirmwareOta(payload: Record<string, any>): Promise<SdkResponse>;
  listTelemetry(): Promise<SdkResponse>;
  analyzeTelemetry(payload: Record<string, any>): Promise<SdkResponse>;
  listIncidents(): Promise<SdkResponse>;
  createIncident(payload: Record<string, any>): Promise<SdkResponse>;
  closeIncident(incidentId: string, payload?: Record<string, any>): Promise<SdkResponse>;
  listVendors(): Promise<SdkResponse>;
  registerVendor(payload: Record<string, any>): Promise<SdkResponse>;
  attestVendor(vendorId: string): Promise<SdkResponse>;
  listControls(): Promise<SdkResponse>;
  updateControl(controlId: string, payload: Record<string, any>): Promise<SdkResponse>;
  listWaivers(): Promise<SdkResponse>;
  requestWaiver(payload: Record<string, any>): Promise<SdkResponse>;
  getGovernanceStatus(): Promise<SdkResponse>;
  toggleGlobalFreeze(payload: { active: boolean; reason?: string; totp_code: string }): Promise<SdkResponse>;
  issueAuditPack(payload?: { fleetId?: string }): Promise<SdkResponse>;
  listVault(): Promise<SdkResponse>;
  storeVaultRecord(payload: Record<string, any>): Promise<SdkResponse>;
  rotateVaultKek(): Promise<SdkResponse>;
  decryptVaultRecord(recordId: string): Promise<SdkResponse>;
  setVaultLegalHold(recordId: string, legalHold: boolean): Promise<SdkResponse>;
  shredVaultRecord(recordId: string, payload?: { totp_code: string; forceExpiredBypass?: boolean }): Promise<SdkResponse>;
  listCertificates(): Promise<SdkResponse>;
  getCrl(): Promise<SdkResponse>;
  revokeCertificate(jti: string, payload: { totp_code: string; reason?: string }): Promise<SdkResponse>;
  verifyCertificateRemote(certificate: string): Promise<SdkResponse<VerifyResult>>;
  rotateKeys(): Promise<SdkResponse>;
  listPortalSessions(): Promise<SdkResponse>;
  createPortalSession(payload: Record<string, any>): Promise<SdkResponse>;
  revokePortalSession(portalId: string): Promise<SdkResponse>;
  accessPortal(token: string, pin: string): Promise<SdkResponse>;
  listWebhooks(): Promise<SdkResponse>;
  registerWebhook(payload: Record<string, any>): Promise<SdkResponse>;
  rotateWebhookSecret(webhookId: string): Promise<SdkResponse>;
  testWebhooks(eventType?: string): Promise<SdkResponse>;
  verifyAuditChain(): Promise<SdkResponse>;
  exportCsv(dataset: string): Promise<SdkResponse>;
  getDossier(fleetId?: string | null): Promise<SdkResponse>;
  static verifyCertificateOffline(certificate: string, keyRecordsOrJwks: any, options?: VerifyOptions): VerifyResult;
}

export interface DispatchGateMiddlewareOptions extends DroneSecForgeClientOptions {
  client?: DroneSecForgeClient;
  fleetId?: string;
  resolveFleetId?: (req: any) => string | undefined;
  gatePayloadResolver?: (req: any, fleetId: string) => Promise<Record<string, any>> | Record<string, any>;
}

export declare function createDroneSecDispatchGateMiddleware(
  options?: DispatchGateMiddlewareOptions
): (req: any, res: any, next: () => void) => Promise<any>;

export declare const CERT_PREFIXES: Record<string, CertificatePrefix>;
export declare function verifyEd25519Certificate(token: string, keyRecordsOrJwks: any): VerifyResult;
export declare function validateCta2063Serial(serial: string): Record<string, any>;
export declare function generateCta2063Serial(mfrCode?: string, uniqueSerial?: string): string;
export declare function validateFaaRegistration(reg: string): Record<string, any>;
export declare function validateEasaOperatorId(operatorId: string): Record<string, any>;
export declare function generateEasaOperatorId(countryCode?: string, base12?: string): string;
export declare function validateIcao24Hex(hex: string): Record<string, any>;
export declare function validateFccId(fccId: string): Record<string, any>;
export declare function classifyFleetScope(fleet: Record<string, any>): Record<string, any>;
export declare function evaluatePreFlightGate(input: Record<string, any>, fleetScope?: Record<string, any> | null): Record<string, any>;
export declare function evaluateFirmwareOta(release: Record<string, any>, options?: { globalFreezeActive?: boolean }): Record<string, any>;
export declare function verifyFirmwareDetachedSignature(sha256DigestHex: string, signatureB64: string, publicKeyPemOrJwk: string | Record<string, any>): { valid: boolean; error?: string };
export declare function analyzeTelemetryStream(frames: any[], options?: Record<string, any>): Record<string, any>;
export declare function calculateIncidentClocksAndExposure(incident: Record<string, any>): Record<string, any>;
export declare function evaluateMissionCorridor(mission: Record<string, any>, options?: { nfzZones?: any[] }): Record<string, any>;
export declare const DEFAULT_NFZ_ZONES: Array<Record<string, any>>;
