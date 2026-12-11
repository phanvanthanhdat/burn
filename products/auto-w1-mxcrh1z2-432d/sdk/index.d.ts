export interface HydroSecClientOptions {
  baseUrl?: string;
  apiKey?: string;
  actor?: string;
}

export interface ApiResponse<T = any> {
  ok: boolean;
  status: number;
  data: T;
  headers: Headers;
}

export interface CertificateVerificationResult {
  valid: boolean;
  certType?: string;
  kid?: string;
  jti?: string;
  expired?: boolean;
  revoked?: boolean;
  payload?: Record<string, any>;
  error?: string;
}

export declare class HydroSecForgeClient {
  baseUrl: string;
  apiKey: string;
  actor: string;

  constructor(options?: HydroSecClientOptions);
  health(): Promise<ApiResponse>;
  getJwks(): Promise<ApiResponse<{ keys: any[] }>>;
  validateIdentifiers(payload: {
    nidId?: string;
    fercProjectNumber?: string;
    icoldId?: string;
    eicCode?: string;
    eiaPlantCode?: string;
    hydroAssetId?: string;
  }): Promise<ApiResponse>;
  listDams(): Promise<ApiResponse>;
  registerDam(payload: Record<string, any>): Promise<ApiResponse>;
  evaluateSafetyGate(damId: string, payload: Record<string, any>): Promise<ApiResponse>;
  evaluateTelemetry(damId: string, payload: Record<string, any>): Promise<ApiResponse>;
  assessControl(damId: string, controlId: string, payload: { status: 'PASS' | 'FAIL' | 'NOT_ASSESSED'; evidenceId?: string; notes?: string }): Promise<ApiResponse>;
  requestWaiver(damId: string, payload: { controlId: string; compensatingControl: string; durationDays?: number; totpCode: string }): Promise<ApiResponse>;
  getPosture(damId: string): Promise<ApiResponse>;
  evaluateFirmwareRelease(payload: Record<string, any>): Promise<ApiResponse>;
  setEmergencyFreeze(active: boolean, reason?: string): Promise<ApiResponse>;
  declareIncident(payload: Record<string, any>): Promise<ApiResponse>;
  sealEvidence(payload: Record<string, any>): Promise<ApiResponse>;
  unsealEvidence(evidenceId: string): Promise<ApiResponse>;
  verifyAuditChain(): Promise<ApiResponse>;
  verifyCertificateOffline(token: string, options?: { expectedPrefix?: string; revokedJtis?: Set<string> }): Promise<CertificateVerificationResult>;
}

export declare function hydroReleaseGateMiddleware(options: {
  client: HydroSecForgeClient;
  damId?: string | ((req: any) => string);
  minScorePercent?: number;
}): (req: any, res: any, next: (err?: any) => void) => Promise<void>;

export declare function verifyCertificate(
  token: string,
  keyRecordsOrJwks: any,
  options?: { expectedPrefix?: string; revokedJtis?: Set<string> }
): CertificateVerificationResult;
