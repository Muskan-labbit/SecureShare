export type FileStatus = 'active' | 'destroyed';
export type LinkStatus = 'active' | 'expired' | 'revoked' | 'exhausted';
export type AuditSeverity = 'info' | 'warning' | 'critical';
export type AuditAction =
  | 'auth_register'
  | 'auth_login'
  | 'auth_login_failed'
  | 'auth_logout'
  | 'auth_rate_limited'
  | 'file_uploaded'
  | 'file_upload_blocked'
  | 'file_deleted'
  | 'file_auto_destroyed'
  | 'link_created'
  | 'link_revoked'
  | 'link_expired'
  | 'download_success'
  | 'download_failed_password'
  | 'download_blocked_expired'
  | 'download_blocked_limit'
  | 'download_blocked_rate_limit'
  | 'settings_updated'
  | 'samples_loaded';

export interface SecuritySettings {
  defaultExpiryMinutes: number;
  defaultMaxDownloads: number;
  autoDeleteAfterExhaust: boolean;
  autoDeleteAfterExpiry: boolean;
  retentionHours: number;
  maxUploadSizeMb: number;
  sessionTimeoutHours: number;
  requireStrongReceiverPassword: boolean;
  alertThresholdFailedAttempts: number;
}

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: string;
  createdAt: string;
  settings: SecuritySettings;
}

export interface StoredFileView {
  id: string;
  originalName: string;
  extension: string;
  mimeType: string;
  sizeBytes: number;
  ciphertextSizeBytes: number;
  sha256Prefix: string;
  algorithm: 'AES-256-GCM';
  status: FileStatus;
  uploadedAt: string;
  retentionExpiresAt: string | null;
  destroyedAt: string | null;
  destroyReason: string | null;
  activeLinkCount: number;
  totalLinkCount: number;
  totalDownloads: number;
  isSample: boolean;
  keyAvailable: boolean;
}

export interface ShareLinkView {
  id: string;
  fileId: string;
  fileName: string;
  tokenPrefix: string;
  label: string;
  status: LinkStatus;
  createdAt: string;
  expiresAt: string;
  maxDownloads: number;
  downloadCount: number;
  oneTime: boolean;
  selfDestructOnExhaust: boolean;
  passwordProtected: boolean;
  lastAccessedAt: string | null;
  failedAttempts: number;
  revokedAt: string | null;
  isSample: boolean;
}

export interface CreatedLinkResult {
  link: ShareLinkView;
  shareUrl: string;
  rawToken: string;
}

export interface AuditEventView {
  id: string;
  timestamp: string;
  action: AuditAction;
  severity: AuditSeverity;
  summary: string;
  targetName: string | null;
  ipMasked: string;
  detail: string | null;
  isSample: boolean;
}

export interface DashboardData {
  metrics: {
    totalFiles: number;
    activeFiles: number;
    destroyedFiles: number;
    activeLinks: number;
    expiredLinks: number;
    revokedLinks: number;
    totalDownloads: number;
    failedAttempts24h: number;
    storageUsedBytes: number;
    storageQuotaBytes: number;
  };
  activitySeries: Array<{
    label: string;
    downloads: number;
    blocked: number;
    uploads: number;
  }>;
  storageByType: Array<{
    type: string;
    bytes: number;
    count: number;
  }>;
  recentEvents: AuditEventView[];
  suspiciousAlerts: AuditEventView[];
  expiringSoon: ShareLinkView[];
}

export interface PublicShareInfo {
  status: 'active' | 'expired' | 'revoked' | 'exhausted' | 'destroyed' | 'not_found';
  fileName?: string;
  extension?: string;
  sizeBytes?: number;
  algorithm?: string;
  sha256Prefix?: string;
  expiresAt?: string;
  remainingDownloads?: number;
  maxDownloads?: number;
  oneTime?: boolean;
  label?: string;
  passwordRequired?: boolean;
  message?: string;
  isSample?: boolean;
  keyAvailable?: boolean;
}

export interface SecurityPosture {
  encryption: {
    algorithm: string;
    mode: string;
    keyWrapping: string;
    masterKeySource: 'env' | 'ephemeral_memory';
    integrityVerification: string;
  };
  authentication: {
    passwordHashing: string;
    tokenStorage: string;
    sessionTransport: string;
    comparisonMethod: string;
  };
  protections: Array<{
    name: string;
    status: 'implemented' | 'simulated_note';
    description: string;
  }>;
  allowedExtensions: string[];
  maxHardLimitMb: number;
}

export type PageId =
  | 'dashboard'
  | 'upload'
  | 'generate-link'
  | 'files'
  | 'history'
  | 'settings';
