export interface RigSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
}

export interface ApiResponse<T = any> {
  status: number;
  ok: boolean;
  data: T;
}

export class RigSecForgeClient {
  constructor(options?: RigSecForgeClientOptions);
  health(): Promise<ApiResponse>;
  getJwks(): Promise<ApiResponse>;
  listFacilities(): Promise<ApiResponse>;
  registerFacility(payload: Record<string, any>): Promise<ApiResponse>;
  evaluateBopSafetyGate(payload: Record<string, any>): Promise<ApiResponse>;
  evaluateFirmwareOtaGate(payload: Record<string, any>): Promise<ApiResponse>;
  toggleEmergencyFreeze(payload: Record<string, any>): Promise<ApiResponse>;
  evaluateOffshoreTelemetry(payload: Record<string, any>): Promise<ApiResponse>;
  recordIncident(payload: Record<string, any>): Promise<ApiResponse>;
  getControls(facilityId: string): Promise<ApiResponse>;
  sealAuditPack(facilityId: string): Promise<ApiResponse>;
  verifyCertificateRemote(token: string, expectedPrefix?: string): Promise<ApiResponse>;
  static verifyCertificateOffline(
    token: string,
    jwks: { keys: any[] } | any[],
    options?: { expectedPrefix?: string; revokedJtis?: string[] }
  ): { valid: boolean; certType?: string; kid?: string; jti?: string; payload?: any; error?: string };
}

export function createRigReleaseGateMiddleware(options?: {
  client?: RigSecForgeClient;
  baseUrl?: string;
  apiKey?: string;
  facilityId?: string;
  resolveFacilityId?: (req: any) => string | undefined;
}): (req: any, res: any, next: () => void) => Promise<void>;

export function validateApiWellNumber(raw: string): { valid: boolean; normalized?: string; error?: string };
export function validateBseeComplexId(raw: string): { valid: boolean; normalized?: string; error?: string };
export function validateImoNumber(raw: string): { valid: boolean; normalized?: string; error?: string };
export function generateValidImoNumber(prefix6?: string): string;
export function validateNordicUkFieldId(raw: string): { valid: boolean; normalized?: string; error?: string };
export function validateOffshoreAssetId(raw: string): { valid: boolean; normalized?: string; error?: string };
export function classifyOffshoreFacility(input: Record<string, any>): Record<string, any>;
export function evaluateBopSafetyGate(input: Record<string, any>): Record<string, any>;
export function evaluateFirmwareOtaGate(input: Record<string, any>, globalFreezeActive?: boolean): Record<string, any>;
export function evaluateOffshoreTelemetry(input: Record<string, any>): Record<string, any>;
export function evaluateOffshoreIncident(input: Record<string, any>): Record<string, any>;
