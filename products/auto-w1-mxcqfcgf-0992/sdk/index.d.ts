export interface SolarSecForgeOptions {
  baseUrl?: string;
  apiKey?: string;
}

export interface SolarIdValidationInput {
  eiaPlantCode?: string;
  nercNcrId?: string;
  entsoeEicCode?: string;
  lfdi?: string;
  sfdi?: string;
  sunspecModels?: number[];
}

export interface EsigPayload {
  esig: {
    pin: string;
    mfaCode: string;
    meaning?: string;
  };
  [key: string]: unknown;
}

export class SolarSecForgeClient {
  constructor(options?: SolarSecForgeOptions);
  request<T = unknown>(method: string, path: string, body?: unknown): Promise<T>;
  health(): Promise<Record<string, unknown>>;
  getJwks(): Promise<{ keys: Array<Record<string, unknown>> }>;
  getOverview(): Promise<Record<string, unknown>>;
  validateSolarIds(payload: SolarIdValidationInput): Promise<Record<string, unknown>>;
  listPlants(): Promise<{ plants: Array<Record<string, unknown>> }>;
  createPlant(payload: Record<string, unknown>): Promise<{ plant: Record<string, unknown> }>;
  getPlantReadiness(plantId: string): Promise<Record<string, unknown>>;
  runAuditRegression(plantId: string): Promise<{ gateStatus: 'PASS' | 'FAIL'; regressions: string[] }>;
  certifyPlant(plantId: string, payload: EsigPayload): Promise<Record<string, unknown>>;
  registerInverter(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  evaluateInverter(inverterId: string, payload?: Record<string, unknown>): Promise<Record<string, unknown>>;
  submitFirmwareOta(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  approveFirmwareOta(packageId: string, payload: EsigPayload): Promise<Record<string, unknown>>;
  setEmergencyGridFreeze(active: boolean, reason?: string): Promise<Record<string, unknown>>;
  openIncident(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  runRadarSweep(): Promise<Record<string, unknown>>;
  verifyCertificate(token: string): Promise<{ valid: boolean; certType?: string; payload?: Record<string, unknown> }>;
  verifyAuditChain(): Promise<{ valid: boolean; checked: number; headHash: string }>;
  mintPortalToken(payload: Record<string, unknown>): Promise<Record<string, unknown>>;
  revokePortalToken(jti: string): Promise<Record<string, unknown>>;
}

export function createSolarReleaseGateMiddleware(options: {
  baseUrl: string;
  apiKey: string;
  plantId?: string;
}): (req: unknown, res: unknown, next: (err?: unknown) => void) => Promise<void>;
