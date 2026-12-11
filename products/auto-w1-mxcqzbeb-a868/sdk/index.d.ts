export interface H2SecForgeClientOptions {
  baseUrl: string;
  apiKey?: string;
}

export interface ApiResponse<T = any> {
  status: number;
  ok: boolean;
  data: T;
}

export interface CertificateVerifyResult {
  valid: boolean;
  certType?: string;
  kid?: string;
  jti?: string;
  payload?: Record<string, any>;
  error?: string;
  revoked?: boolean;
  expired?: boolean;
}

export class H2SecForgeClient {
  constructor(options: H2SecForgeClientOptions);
  health(): Promise<ApiResponse>;
  getJwks(): Promise<ApiResponse<{ keys: Record<string, any>[] }>>;
  getOverview(): Promise<ApiResponse>;
  listFacilities(): Promise<ApiResponse>;
  registerFacility(input: Record<string, any>): Promise<ApiResponse>;
  evaluateSafetyGate(facilityId: string, input: Record<string, any>): Promise<ApiResponse>;
  evaluateFirmwareGate(facilityId: string, input: Record<string, any>): Promise<ApiResponse>;
  verifyRfnboBatch(facilityId: string, input: Record<string, any>): Promise<ApiResponse>;
  declareIncident(facilityId: string, input: Record<string, any>): Promise<ApiResponse>;
  getControls(facilityId: string): Promise<ApiResponse>;
  assessControl(facilityId: string, controlId: string, input: Record<string, any>): Promise<ApiResponse>;
  issueAuditPack(facilityId: string): Promise<ApiResponse>;
  toggleEmergencyFreeze(active: boolean, reason?: string): Promise<ApiResponse>;
  verifyAuditChain(): Promise<ApiResponse>;
  verifyCertificateOffline(token: string, expectedPrefix?: string): Promise<CertificateVerifyResult>;
}

export function createReleaseGateMiddleware(
  client: H2SecForgeClient,
  options?: { facilityId?: string; extractPayload?: (req: any) => Record<string, any> }
): (req: any, res: any, next: () => void) => Promise<void>;

export function verifyCertificate(token: string, keyRecordsOrJwks: any, options?: { expectedPrefix?: string; revokedJtis?: Set<string> }): CertificateVerifyResult;
export function validateEicCode(eic: string): { valid: boolean; normalized?: string; error?: string };
export function validateHrsStationId(hrsId: string): { valid: boolean; normalized?: string; error?: string };
export function validateDoeH2HubOrFrsId(id: string): { valid: boolean; format?: string; error?: string };
export function validateElectrolyzerAssetId(assetId: string): { valid: boolean; technology?: string; error?: string };
export function validateAtexCertificate(certId: string, gasGroup?: string, tempClass?: string): { valid: boolean; hydrogenSafe: boolean; reason?: string; error?: string };
export function validateSaeJ2601Profile(profileCode: string, telemetry?: Record<string, number>): { valid: boolean; profile?: string; violations?: string[]; error?: string };
