export interface SdkResponse<T = any> {
  status: number;
  ok: boolean;
  data: T;
}

export interface LngSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
}

export interface VerifyOptions {
  expectedPrefix?: 'LNSC1' | 'LNSG1' | 'LNFW1' | 'LNCR1' | 'LNIN1' | 'LNVN1' | 'LNWV1' | 'LNPA1' | 'LNPT1';
  revokedJtis?: string[];
}

export interface VerifyResult {
  valid: boolean;
  certType?: string;
  kid?: string;
  jti?: string;
  payload?: Record<string, any>;
  error?: string;
}

export declare class LngSecForgeClient {
  baseUrl: string;
  apiKey: string;
  constructor(options?: LngSecForgeClientOptions);
  health(): Promise<SdkResponse>;
  getJwks(): Promise<SdkResponse>;
  listFacilities(): Promise<SdkResponse>;
  registerFacility(payload: Record<string, any>): Promise<SdkResponse>;
  evaluateSafetyPlcGate(payload: Record<string, any>): Promise<SdkResponse>;
  evaluateFirmwareOtaGate(payload: Record<string, any>): Promise<SdkResponse>;
  toggleEmergencyFreeze(payload: { active: boolean; reason?: string; totpCode: string }): Promise<SdkResponse>;
  evaluateCryogenicTelemetry(payload: Record<string, any>): Promise<SdkResponse>;
  recordIncident(payload: Record<string, any>): Promise<SdkResponse>;
  getControls(facilityId: string): Promise<SdkResponse>;
  sealAuditPack(facilityId: string): Promise<SdkResponse>;
  verifyCertificateRemote(token: string, expectedPrefix?: string): Promise<SdkResponse<VerifyResult>>;
  static verifyCertificateOffline(token: string, jwks: any, options?: VerifyOptions): VerifyResult;
}

export interface ReleaseGateMiddlewareOptions extends LngSecForgeClientOptions {
  client?: LngSecForgeClient;
  facilityId?: string;
  resolveFacilityId?: (req: any) => string | undefined;
}

export declare function createLngReleaseGateMiddleware(
  options?: ReleaseGateMiddlewareOptions
): (req: any, res: any, next: () => void) => Promise<any>;

export declare function verifyCertificate(token: string, keyRecordsOrJwks: any, options?: VerifyOptions): VerifyResult;
export declare function validatePhmsaLngId(id: string): { valid: boolean; normalized?: string; opid?: string; error?: string };
export declare function validateFercDocket(docket: string): { valid: boolean; normalized?: string; error?: string };
export declare function validateUscgFacilityId(id: string): { valid: boolean; normalized?: string; error?: string };
export declare function validateImoNumber(imo: string): { valid: boolean; normalized?: string; error?: string };
export declare function generateValidImoNumber(first6: string): string;
export declare function validateEicCode(code: string): { valid: boolean; normalized?: string; error?: string };
export declare function generateEicCode(prefix15: string): string;
export declare function validateLngAssetId(id: string): { valid: boolean; normalized?: string; error?: string };
export declare function classifyLngFacility(input: Record<string, any>): Record<string, any>;
export declare function evaluateSafetyPlcGate(input: Record<string, any>): Record<string, any>;
export declare function evaluateFirmwareOtaGate(input: Record<string, any>, options?: { globalEmergencyFreeze?: boolean }): Record<string, any>;
export declare function evaluateCryogenicTelemetry(input: Record<string, any>): Record<string, any>;
export declare function evaluateLngIncident(input: Record<string, any>): Record<string, any>;
