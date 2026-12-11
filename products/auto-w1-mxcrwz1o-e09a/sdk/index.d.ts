export interface SdkResponse<T = any> {
  ok: boolean;
  status: number;
  data: T;
  headers: Headers;
}

export interface CCUSSecForgeClientOptions {
  baseUrl?: string;
  apiKey?: string;
}

export class CCUSSecForgeClient {
  baseUrl: string;
  apiKey: string;
  constructor(options?: CCUSSecForgeClientOptions);
  health(): Promise<SdkResponse>;
  getJwks(): Promise<SdkResponse>;
  getDashboard(): Promise<SdkResponse>;
  validateIdentifiers(payload: {
    apiWellNumber?: string;
    epaGhgrpId?: string;
    epaClassViPermit?: string;
    euEtsInstallationId?: string;
    ccusAssetId?: string;
  }): Promise<SdkResponse>;
  listFacilities(): Promise<SdkResponse>;
  registerFacility(payload: Record<string, unknown>): Promise<SdkResponse>;
  evaluateSafetyGate(payload: Record<string, unknown>): Promise<SdkResponse>;
  evaluateFirmwareOta(payload: Record<string, unknown>, totpCode: string): Promise<SdkResponse>;
  setEmergencyFreeze(active: boolean, reason: string, totpCode: string): Promise<SdkResponse>;
  evaluateMrvBatch(payload: Record<string, unknown>): Promise<SdkResponse>;
  logIncident(payload: Record<string, unknown>): Promise<SdkResponse>;
  getPosture(facilityId: string): Promise<SdkResponse>;
  issueAttestation(facilityId: string): Promise<SdkResponse>;
  verifyAuditChain(): Promise<SdkResponse>;
  verifyCertificateOffline(
    token: string,
    jwks: { keys: Array<Record<string, unknown>> },
    options?: { expectedPrefix?: string; revokedJtis?: Set<string> },
  ): { valid: boolean; certType?: string; kid?: string; jti?: string; payload?: Record<string, unknown>; error?: string };
  verifyWebhookSignature(rawBody: string, signatureHeader: string, secret: string, maxSkewSec?: number): boolean;
}

export function createCcusReleaseGateMiddleware(options: {
  client: CCUSSecForgeClient;
  facilityId?: string;
}): (req: any, res: any, next: () => void) => Promise<void>;
