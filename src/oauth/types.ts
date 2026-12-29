export type SsoMode = 'isolated' | 'shared';

export interface AppConfig {
  app_id: string;
  resources: string[];
  default_resource?: string;
  name: string;
  logo_url?: string;
  logo_svg?: string;
  accent_color: string;
  support_email: string;
  from_email?: string;
  email_subject_template?: string;
  allowed_scopes: string[];
  /** Human-readable text shown for each scope on the consent page. */
  scope_descriptions?: Record<string, string>;
  default_scopes: string[];
  sso_mode?: SsoMode;
}

export interface OAuthClientRow {
  client_id: string;
  client_name: string | null;
  client_uri: string | null;
  logo_uri: string | null;
  redirect_uris: string;
  token_endpoint_auth_method: string;
  client_secret_hash: string | null;
  grant_types: string;
  response_types: string;
  created_at: number;
  last_used_at: number | null;
  created_ip_hash: string | null;
}

export interface AuthRequestRow {
  id: string;
  client_id: string;
  app_id: string;
  redirect_uri: string;
  state: string | null;
  code_challenge: string;
  code_challenge_method: string;
  scope: string;
  resource: string;
  user_id: string | null;
  email: string | null;
  step: string;
  csrf_hash: string;
  created_at: number;
  expires_at: number;
  /** Set when this sign-in approves a device; redirect_uri is then empty. */
  device_code_hash: string | null;
}

export interface DeviceCodeRow {
  device_code_hash: string;
  user_code: string;
  client_id: string;
  app_id: string;
  scope: string;
  resource: string;
  status: 'pending' | 'approved' | 'denied' | 'used' | 'replayed';
  user_id: string | null;
  issued_family_id: string | null;
  last_polled_at: number | null;
  created_ip_hash: string;
  created_at: number;
  expires_at: number;
}

export interface AuthCodeRow {
  code_hash: string;
  client_id: string;
  app_id: string;
  user_id: string;
  redirect_uri: string;
  scope: string;
  resource: string;
  code_challenge: string;
  code_challenge_method: string;
  issued_family_id: string | null;
  created_at: number;
  expires_at: number;
  used_at: number | null;
}

export interface RefreshFamilyRow {
  family_id: string;
  client_id: string;
  app_id: string;
  user_id: string;
  scope: string;
  resource: string;
  absolute_expires_at: number;
  created_at: number;
  revoked_at: number | null;
}

export interface RefreshTokenRow {
  token_hash: string;
  family_id: string;
  status: string;
  expires_at: number;
  created_at: number;
  rotated_at: number | null;
  successor_ciphertext: string | null;
  successor_iv: string | null;
}

export interface OAuthErrorBody {
  error: string;
  error_description?: string;
}
