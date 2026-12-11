export interface WindSecForgeClientOptions {
  baseUrl: string;
  apiKey?: string;
}

export interface CertificateVerifyResult {
  valid: boolean;
  prefix?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  reason?: string;
}

export class WindSecForgeClient {
  constructor(options: WindSecForgeClientOptions);
  request<T = any>(method: string, path: string, body?: unknown): Promise<T>;
  health(): Promise<{ ok: boolean; product: string; version: string; farms: number; auditEntries: number; ts: string }>;
  getJwks(): Promise<{ keys: Array<Record<string, string>> }>;
  getOverview(): Promise<Record<string, any>>;
  validateEic(code: string): Promise<{ valid: boolean; code: string; issuingOffice?: string; objectType?: string; reason?: string }>;
  validateIec61400(id: string, eiaPlantCode?: string): Promise<Record<string, any>>;
  listFarms(): Promise<{ farms: any[] }>;
  registerFarm(payload: Record<string, unknown>): Promise<{ farm: any; posture: any }>;
  certifyFarm(farmId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<Record<string, any>>;
  listControls(farmId?: string): Promise<{ controls: any[] }>;
  updateControl(controlId: string, payload: Record<string, unknown>): Promise<{ control: any }>;
  listNodes(farmId?: string): Promise<{ nodes: any[] }>;
  registerNode(payload: Record<string, unknown>): Promise<{ node: any }>;
  approveNode(nodeId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<{ node: any }>;
  listAudits(farmId?: string): Promise<{ audits: any[] }>;
  recordAudit(payload: Record<string, unknown>): Promise<{ audit: any }>;
  approveAudit(auditId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<{ audit: any }>;
  listOta(farmId?: string): Promise<{ otaReleases: any[] }>;
  stageOta(payload: Record<string, unknown>): Promise<{ ota: any }>;
  approveOta(otaId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<{ ota: any }>;
  deployOta(otaId: string): Promise<{ ota: any }>;
  abortOta(otaId: string, reason: string): Promise<{ ota: any }>;
  listIncidents(farmId?: string): Promise<{ incidents: any[] }>;
  openIncident(payload: Record<string, unknown>): Promise<{ incident: any }>;
  updateIncident(incidentId: string, payload: Record<string, unknown>): Promise<{ incident: any }>;
  closeIncident(incidentId: string, payload: { rootCause: string; esigPin: string; signatureMeaning: string }): Promise<{ incident: any }>;
  listVendors(farmId?: string): Promise<{ vendors: any[] }>;
  registerVendor(payload: Record<string, unknown>): Promise<{ vendor: any }>;
  approveVendor(vendorId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<{ vendor: any }>;
  requestWaiver(payload: Record<string, unknown>): Promise<{ waiver: any }>;
  approveWaiver(waiverId: string, payload: { esigPin: string; signatureMeaning: string }): Promise<{ waiver: any }>;
  setOtaFreeze(active: boolean, reason?: string): Promise<{ governance: any }>;
  runRadar(): Promise<{ report: any }>;
  storeVault(payload: Record<string, unknown>): Promise<{ document: any }>;
  decryptVault(id: string): Promise<{ document: any }>;
  verifyAuditChain(): Promise<{ valid: boolean; count: number; headHash?: string }>;
  static verifyCertificateOffline(token: string, expectedPrefix: string | null, jwks: unknown): CertificateVerifyResult;
}
