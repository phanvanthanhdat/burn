export interface SubseaClientOptions {
  baseUrl: string;
  apiKey?: string | null;
  fetchImpl?: typeof fetch;
}

export interface JwkKey {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  kid: string;
  use?: string;
  alg?: string;
  status?: string;
}

export interface JwksDocument {
  keys: JwkKey[];
}

export interface CertificateVerificationResult {
  valid: boolean;
  prefix?: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  reason?: string;
}

export interface WebhookVerificationResult {
  valid: boolean;
  matched_slot?: 'v1' | 'v1_prev';
  timestamp?: number;
  reason?: string;
  age_sec?: number;
}

export interface RawHttpResponse {
  status: number;
  headers: Headers;
  text: string;
}

export function verifyCertificateOffline(
  token: string,
  jwks: JwksDocument | JwkKey[],
  expectedPrefix?: string | null
): CertificateVerificationResult;

export function verifyWebhookSignature(
  signatureHeader: string,
  rawBody: string,
  secret: string,
  maxAgeSec?: number
): WebhookVerificationResult;

export class SubseaSecForgeClient {
  baseUrl: string;
  apiKey: string | null;

  constructor(options: SubseaClientOptions);

  request(
    method: string,
    path: string,
    options?: {
      body?: unknown;
      headers?: Record<string, string>;
      raw?: boolean;
      skipAuth?: boolean;
    }
  ): Promise<any>;

  health(): Promise<Record<string, unknown>>;
  getJwks(): Promise<JwksDocument>;
  getOpenApi(): Promise<Record<string, unknown>>;
  getWidgetSummary(): Promise<Record<string, unknown>>;
  verifyCertificate(certificate: string, expectedPrefix?: string | null): Promise<CertificateVerificationResult>;
  viewPortal(token: string, pin?: string | null): Promise<Record<string, unknown>>;

  getDashboard(): Promise<Record<string, unknown>>;
  getTotpStatus(): Promise<Record<string, unknown>>;
  validateIdentifiers(payload: {
    icpc_system_id?: string;
    un_locode?: string;
    fcc_scl_file_number?: string;
    imo_vessel?: string;
    mmsi?: string;
    entsoe_eic?: string;
    subsea_asset_id?: string;
  }): Promise<{ all_valid: boolean; results: Record<string, unknown> }>;

  listCables(): Promise<{ cables: Record<string, unknown>[] }>;
  registerCable(payload: Record<string, unknown>): Promise<{ cable: Record<string, unknown> }>;
  getCable(cableSystemId: string): Promise<{ cable: Record<string, unknown> }>;

  listGates(): Promise<{ evaluations: Record<string, unknown>[] }>;
  evaluateGate(payload: Record<string, unknown>): Promise<{
    evaluation: Record<string, unknown>;
    certificate: string | null;
    certificate_jti: string | null;
  }>;

  listFirmware(): Promise<{ emergency_freeze: Record<string, unknown>; releases: Record<string, unknown>[] }>;
  evaluateFirmware(payload: Record<string, unknown>): Promise<{
    release: Record<string, unknown>;
    certificate: string | null;
    certificate_jti: string | null;
  }>;
  setEmergencyFreeze(payload: {
    active: boolean;
    actor: string;
    approver_id: string;
    totp_code: string;
    reason?: string;
  }): Promise<{ emergency_freeze: Record<string, unknown> }>;

  listTelemetry(): Promise<{ samples: Record<string, unknown>[] }>;
  ingestTelemetry(payload: Record<string, unknown>): Promise<{ sample: Record<string, unknown> }>;
  listMaritimeIntrusions(): Promise<{ intrusions: Record<string, unknown>[] }>;
  evaluateMaritimeIntrusion(payload: Record<string, unknown>): Promise<{
    intrusion: Record<string, unknown>;
    certificate: string | null;
    certificate_jti: string | null;
  }>;

  listIncidents(): Promise<{ incidents: Record<string, unknown>[] }>;
  declareIncident(payload: Record<string, unknown>): Promise<{
    incident: Record<string, unknown>;
    certificate: string;
    certificate_jti: string;
  }>;
  acknowledgeIncident(
    incidentId: string,
    payload: { actor?: string; status?: 'ACKNOWLEDGED' | 'RESOLVED' }
  ): Promise<{ incident: Record<string, unknown> }>;

  listControls(): Promise<{ controls: Record<string, unknown>[] }>;
  updateControl(
    controlId: string,
    payload: { status: 'PASS' | 'FAIL' | 'WAIVED' | 'IN_REMEDIATION'; actor?: string; evidence_note?: string }
  ): Promise<{ control: Record<string, unknown> }>;
  getCompliancePosture(options?: { sign?: boolean }): Promise<{
    posture: Record<string, unknown>;
    certificate: string | null;
    certificate_jti: string | null;
  }>;
  listWaivers(): Promise<{ waivers: Record<string, unknown>[] }>;
  createWaiver(payload: {
    control_id: string;
    requester_id: string;
    approver_id: string;
    totp_code: string;
    compensating_control: string;
    duration_days?: number;
  }): Promise<{ waiver: Record<string, unknown>; certificate: string; certificate_jti: string }>;

  listVendors(): Promise<{ vendors: Record<string, unknown>[] }>;
  screenVendor(payload: {
    name: string;
    category?: string;
    jurisdiction?: string;
    hrv_flag?: boolean;
    actor?: string;
  }): Promise<{ vendor: Record<string, unknown>; certificate: string | null; certificate_jti: string | null }>;

  listVault(): Promise<{ active_kek_id: string; records: Record<string, unknown>[] }>;
  storeVault(payload: {
    cable_system_id?: string;
    classification?: string;
    evidence_type?: string;
    retention_days?: number;
    legal_hold?: boolean;
    payload: unknown;
    actor?: string;
  }): Promise<{ record: Record<string, unknown> }>;
  retrieveVault(recordId: string): Promise<{ record: Record<string, unknown> }>;
  setVaultLegalHold(
    recordId: string,
    legalHold: boolean,
    actor?: string
  ): Promise<{ ok: boolean; record_id: string; legal_hold: boolean; kek_id: string }>;
  rotateVaultKek(actor?: string): Promise<{
    old_kek_id: string | null;
    new_kek_id: string;
    reencrypted_records: number;
  }>;
  shredVault(
    recordId: string,
    payload: { actor: string; approver_id: string; totp_code: string }
  ): Promise<{ ok: boolean; record_id: string; shredded: boolean }>;
  auditVault(): Promise<Record<string, unknown>>;

  listCertificates(): Promise<{ active_kid: string; certificates: Record<string, unknown>[] }>;
  rotateSigningKey(): Promise<{ active_kid: string; total_keys_in_jwks: number }>;
  mintPortalToken(payload: {
    cable_system_id?: string;
    audience?: string;
    recipient_org?: string;
    ttl_hours?: number;
    pin?: string;
    actor?: string;
  }): Promise<{
    jti: string;
    token: string;
    cable_system_id: string | null;
    audience: string;
    expires_at: string;
    pin_protected: boolean;
  }>;
  revokePortalToken(jti: string): Promise<{ revoked: boolean; jti: string }>;

  listWebhooks(): Promise<{ webhooks: Record<string, unknown>[] }>;
  registerWebhook(payload: {
    name?: string;
    url: string;
    events?: string[];
    active?: boolean;
  }): Promise<{ ok: boolean; webhook: Record<string, unknown>; initial_primary_secret: string }>;
  rotateWebhookSecret(webhookId: string): Promise<{
    ok: boolean;
    webhook: Record<string, unknown>;
    new_primary_secret: string;
  }>;
  testWebhook(event?: string): Promise<{ deliveries: Record<string, unknown>[] }>;
  listWebhookDeliveries(): Promise<{ deliveries: Record<string, unknown>[] }>;

  exportDossierHtml(cableSystemId?: string | null): Promise<RawHttpResponse>;
  exportCsv(type?: 'cables' | 'incidents' | 'controls' | 'maritime'): Promise<RawHttpResponse>;
  exportOfflineBundle(): Promise<Record<string, unknown>>;
  getAuditLedger(): Promise<{ entries: Record<string, unknown>[] }>;
  verifyAuditLedger(): Promise<{ valid: boolean; total_entries?: number; tip_hash?: string; broken_at_seq?: number; reason?: string }>;

  static verifyCertificateOffline: typeof verifyCertificateOffline;
  static verifyWebhookSignature: typeof verifyWebhookSignature;
}

export default SubseaSecForgeClient;
