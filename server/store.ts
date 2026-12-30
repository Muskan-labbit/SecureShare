import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditAction,
  AuditEventView,
  AuditSeverity,
  DashboardData,
  FileStatus,
  LinkStatus,
  SecuritySettings,
  ShareLinkView,
  StoredFileView,
  UserProfile,
} from '../src/types';
import {
  encryptFileEnvelope,
  generateOpaqueToken,
  getMasterKeyMeta,
  hashPassword,
  hashToken,
  type WrappedKeyEnvelope,
} from './crypto';
import { DEFAULT_STORAGE_QUOTA_BYTES, resolveSafeBlobPath } from './security';

const STORAGE_ROOT = path.resolve(process.cwd(), 'vault-storage');
const BLOBS_DIR = path.join(STORAGE_ROOT, 'blobs');
const META_FILE = path.join(STORAGE_ROOT, 'metadata.json');

export interface UserRecord {
  id: string;
  name: string;
  email: string;
  role: string;
  passwordHash: string;
  createdAt: string;
  settings: SecuritySettings;
}

export interface SessionRecord {
  tokenHash: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
}

export interface FileRecord {
  id: string;
  ownerId: string;
  originalName: string;
  extension: string;
  mimeType: string;
  sizeBytes: number;
  status: FileStatus;
  uploadedAt: string;
  retentionExpiresAt: string | null;
  destroyedAt: string | null;
  destroyReason: string | null;
  envelope: WrappedKeyEnvelope;
  isSample: boolean;
}

export interface LinkRecord {
  id: string;
  ownerId: string;
  fileId: string;
  tokenHash: string;
  tokenPrefix: string;
  label: string;
  passwordHash: string;
  status: LinkStatus;
  createdAt: string;
  expiresAt: string;
  maxDownloads: number;
  downloadCount: number;
  oneTime: boolean;
  selfDestructOnExhaust: boolean;
  lastAccessedAt: string | null;
  failedAttempts: number;
  revokedAt: string | null;
  isSample: boolean;
}

export interface AuditRecord {
  id: string;
  ownerId: string;
  timestamp: string;
  action: AuditAction;
  severity: AuditSeverity;
  summary: string;
  targetName: string | null;
  ipMasked: string;
  detail: string | null;
  isSample: boolean;
}

interface PersistedSchema {
  users: UserRecord[];
  files: FileRecord[];
  links: LinkRecord[];
  audits: AuditRecord[];
}

export const DEFAULT_SETTINGS: SecuritySettings = {
  defaultExpiryMinutes: 60,
  defaultMaxDownloads: 1,
  autoDeleteAfterExhaust: true,
  autoDeleteAfterExpiry: true,
  retentionHours: 24,
  maxUploadSizeMb: 25,
  sessionTimeoutHours: 12,
  requireStrongReceiverPassword: true,
  alertThresholdFailedAttempts: 3,
};

export class VaultStore {
  public users = new Map<string, UserRecord>();
  public sessions = new Map<string, SessionRecord>();
  public files = new Map<string, FileRecord>();
  public links = new Map<string, LinkRecord>();
  public linksByTokenHash = new Map<string, string>();
  public audits: AuditRecord[] = [];

  private saveTimer: NodeJS.Timeout | null = null;

  constructor() {
    this.ensureDirs();
    this.loadFromDisk();
  }

  private ensureDirs(): void {
    fs.mkdirSync(BLOBS_DIR, { recursive: true });
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(META_FILE)) return;
    try {
      const raw = fs.readFileSync(META_FILE, 'utf8');
      const parsed = JSON.parse(raw) as Partial<PersistedSchema>;
      for (const u of parsed.users ?? []) {
        this.users.set(u.id, {
          ...u,
          settings: { ...DEFAULT_SETTINGS, ...(u.settings ?? {}) },
        });
      }
      for (const f of parsed.files ?? []) {
        this.files.set(f.id, f);
      }
      for (const l of parsed.links ?? []) {
        this.links.set(l.id, l);
        this.linksByTokenHash.set(l.tokenHash, l.id);
      }
      this.audits = Array.isArray(parsed.audits) ? parsed.audits.slice(0, 1500) : [];
    } catch {
      // Corrupt store file: start clean rather than crashing server boot.
    }
  }

  public scheduleSave(): void {
    if (this.saveTimer) return;
    this.saveTimer = setTimeout(() => {
      this.saveTimer = null;
      this.persistNow();
    }, 150);
  }

  public persistNow(): void {
    try {
      this.ensureDirs();
      const payload: PersistedSchema = {
        users: Array.from(this.users.values()),
        files: Array.from(this.files.values()),
        links: Array.from(this.links.values()),
        audits: this.audits.slice(0, 1500),
      };
      const tmp = `${META_FILE}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, META_FILE);
    } catch {
      // Ignore write failures in read-only environments.
    }
  }

  public getBlobsDir(): string {
    return BLOBS_DIR;
  }

  public writeEncryptedBlob(fileId: string, ciphertext: Buffer): void {
    const safePath = resolveSafeBlobPath(BLOBS_DIR, fileId);
    fs.writeFileSync(safePath, ciphertext, { mode: 0o600 });
  }

  public readEncryptedBlob(fileId: string): Buffer | null {
    const safePath = resolveSafeBlobPath(BLOBS_DIR, fileId);
    if (!fs.existsSync(safePath)) return null;
    return fs.readFileSync(safePath);
  }

  /**
   * Cryptographically overwrites an encrypted blob with random bytes before unlinking it.
   */
  public shredEncryptedBlob(fileId: string): boolean {
    try {
      const safePath = resolveSafeBlobPath(BLOBS_DIR, fileId);
      if (!fs.existsSync(safePath)) return false;
      const stat = fs.statSync(safePath);
      if (stat.size > 0 && stat.size <= 30 * 1024 * 1024) {
        const fd = fs.openSync(safePath, 'r+');
        try {
          const chunkSize = 64 * 1024;
          let offset = 0;
          while (offset < stat.size) {
            const len = Math.min(chunkSize, stat.size - offset);
            const noise = crypto.randomBytes(len);
            fs.writeSync(fd, noise, 0, len, offset);
            offset += len;
          }
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
      }
      fs.unlinkSync(safePath);
      return true;
    } catch {
      return false;
    }
  }

  public blobExists(fileId: string): boolean {
    try {
      const safePath = resolveSafeBlobPath(BLOBS_DIR, fileId);
      return fs.existsSync(safePath);
    } catch {
      return false;
    }
  }

  public isFileKeyAvailable(file: FileRecord): boolean {
    if (file.status !== 'active') return false;
    const { fingerprint } = getMasterKeyMeta();
    return file.envelope.keyFingerprint === fingerprint && this.blobExists(file.id);
  }

  public toUserProfile(user: UserRecord): UserProfile {
    return {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      createdAt: user.createdAt,
      settings: user.settings,
    };
  }

  public createSession(userId: string, timeoutHours: number): { rawToken: string; expiresAt: number } {
    const { rawToken, tokenHash } = generateOpaqueToken(32);
    const now = Date.now();
    const expiresAt = now + Math.max(1, Math.min(timeoutHours, 72)) * 60 * 60 * 1000;
    this.sessions.set(tokenHash, {
      tokenHash,
      userId,
      createdAt: now,
      expiresAt,
    });
    return { rawToken, expiresAt };
  }

  public getSessionUser(rawToken: string): UserRecord | null {
    const tokenHash = hashToken(rawToken);
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    if (session.expiresAt <= Date.now()) {
      this.sessions.delete(tokenHash);
      return null;
    }
    return this.users.get(session.userId) ?? null;
  }

  public deleteSession(rawToken: string): void {
    const tokenHash = hashToken(rawToken);
    this.sessions.delete(tokenHash);
  }

  public findUserByEmail(email: string): UserRecord | null {
    const normalized = email.trim().toLowerCase();
    for (const user of this.users.values()) {
      if (user.email.toLowerCase() === normalized) return user;
    }
    return null;
  }

  public logAudit(params: {
    ownerId: string;
    action: AuditAction;
    severity: AuditSeverity;
    summary: string;
    targetName?: string | null;
    ipMasked?: string;
    detail?: string | null;
    timestamp?: string;
    isSample?: boolean;
  }): AuditRecord {
    const record: AuditRecord = {
      id: `aud_${crypto.randomBytes(8).toString('hex')}`,
      ownerId: params.ownerId,
      timestamp: params.timestamp ?? new Date().toISOString(),
      action: params.action,
      severity: params.severity,
      summary: params.summary,
      targetName: params.targetName ?? null,
      ipMasked: params.ipMasked ?? 'system',
      detail: params.detail ?? null,
      isSample: params.isSample ?? false,
    };
    this.audits.unshift(record);
    if (this.audits.length > 1500) {
      this.audits.length = 1500;
    }
    this.scheduleSave();
    return record;
  }

  public destroyFile(file: FileRecord, reason: string, isAuto: boolean): void {
    if (file.status === 'destroyed') return;
    this.shredEncryptedBlob(file.id);
    file.status = 'destroyed';
    file.destroyedAt = new Date().toISOString();
    file.destroyReason = reason;

    for (const link of this.links.values()) {
      if (link.fileId === file.id && link.status === 'active') {
        link.status = 'revoked';
        link.revokedAt = file.destroyedAt;
      }
    }

    this.logAudit({
      ownerId: file.ownerId,
      action: isAuto ? 'file_auto_destroyed' : 'file_deleted',
      severity: 'info',
      summary: isAuto
        ? `Encrypted file automatically shredded (${reason}).`
        : `Encrypted file permanently deleted and shredded by owner.`,
      targetName: file.originalName,
      detail: `All linked tokens revoked. Ciphertext overwritten before removal.`,
      isSample: file.isSample,
    });
    this.scheduleSave();
  }

  public runSelfDestructSweep(): void {
    const now = Date.now();
    let changed = false;

    // 1. Clean expired sessions
    for (const [hash, session] of this.sessions.entries()) {
      if (session.expiresAt <= now) {
        this.sessions.delete(hash);
      }
    }

    // 2. Expire links whose expiresAt timestamp has elapsed
    for (const link of this.links.values()) {
      if (link.status === 'active' && new Date(link.expiresAt).getTime() <= now) {
        link.status = 'expired';
        changed = true;
        const file = this.files.get(link.fileId);
        this.logAudit({
          ownerId: link.ownerId,
          action: 'link_expired',
          severity: 'info',
          summary: `Temporary sharing link expired and was automatically revoked.`,
          targetName: file?.originalName ?? link.label,
          detail: `Token prefix ${link.tokenPrefix}… reached TTL expiration.`,
          isSample: link.isSample,
        });
      }
    }

    // 3. Enforce retention policy & auto-destroy after expiry
    for (const file of this.files.values()) {
      if (file.status !== 'active') continue;
      const owner = this.users.get(file.ownerId);
      const retentionExpired =
        file.retentionExpiresAt !== null && new Date(file.retentionExpiresAt).getTime() <= now;

      if (retentionExpired) {
        this.destroyFile(file, 'Retention window ended', true);
        changed = true;
        continue;
      }

      if (owner?.settings.autoDeleteAfterExpiry) {
        const fileLinks = Array.from(this.links.values()).filter((l) => l.fileId === file.id);
        const hasActive = fileLinks.some((l) => l.status === 'active');
        const hasExpired = fileLinks.some((l) => l.status === 'expired');
        if (fileLinks.length > 0 && !hasActive && hasExpired) {
          // Only destroy if all links are strictly expired/revoked/exhausted AND created > 1 min ago
          const latestLink = Math.max(...fileLinks.map((l) => new Date(l.expiresAt).getTime()));
          if (now - latestLink > 60 * 1000 && !file.isSample) {
            this.destroyFile(file, 'All sharing links expired', true);
            changed = true;
          }
        }
      }
    }

    if (changed) {
      this.scheduleSave();
    }
  }

  public toFileView(file: FileRecord): StoredFileView {
    const fileLinks = Array.from(this.links.values()).filter((l) => l.fileId === file.id);
    return {
      id: file.id,
      originalName: file.originalName,
      extension: file.extension,
      mimeType: file.mimeType,
      sizeBytes: file.sizeBytes,
      ciphertextSizeBytes: file.envelope.ciphertextSizeBytes,
      sha256Prefix: file.envelope.sha256Hex.slice(0, 16),
      algorithm: 'AES-256-GCM',
      status: file.status,
      uploadedAt: file.uploadedAt,
      retentionExpiresAt: file.retentionExpiresAt,
      destroyedAt: file.destroyedAt,
      destroyReason: file.destroyReason,
      activeLinkCount: fileLinks.filter((l) => l.status === 'active').length,
      totalLinkCount: fileLinks.length,
      totalDownloads: fileLinks.reduce((sum, l) => sum + l.downloadCount, 0),
      isSample: file.isSample,
      keyAvailable: this.isFileKeyAvailable(file),
    };
  }

  public toLinkView(link: LinkRecord): ShareLinkView {
    const file = this.files.get(link.fileId);
    return {
      id: link.id,
      fileId: link.fileId,
      fileName: file?.originalName ?? 'Deleted file',
      tokenPrefix: link.tokenPrefix,
      label: link.label,
      status: link.status,
      createdAt: link.createdAt,
      expiresAt: link.expiresAt,
      maxDownloads: link.maxDownloads,
      downloadCount: link.downloadCount,
      oneTime: link.oneTime,
      selfDestructOnExhaust: link.selfDestructOnExhaust,
      passwordProtected: true,
      lastAccessedAt: link.lastAccessedAt,
      failedAttempts: link.failedAttempts,
      revokedAt: link.revokedAt,
      isSample: link.isSample,
    };
  }

  public toAuditView(audit: AuditRecord): AuditEventView {
    return {
      id: audit.id,
      timestamp: audit.timestamp,
      action: audit.action,
      severity: audit.severity,
      summary: audit.summary,
      targetName: audit.targetName,
      ipMasked: audit.ipMasked,
      detail: audit.detail,
      isSample: audit.isSample,
    };
  }

  public buildDashboard(ownerId: string): DashboardData {
    this.runSelfDestructSweep();

    const userFiles = Array.from(this.files.values()).filter((f) => f.ownerId === ownerId);
    const userLinks = Array.from(this.links.values()).filter((l) => l.ownerId === ownerId);
    const userAudits = this.audits.filter((a) => a.ownerId === ownerId);

    const activeFiles = userFiles.filter((f) => f.status === 'active');
    const activeLinks = userLinks.filter((l) => l.status === 'active');
    const expiredLinks = userLinks.filter((l) => l.status === 'expired');
    const revokedLinks = userLinks.filter((l) => l.status === 'revoked' || l.status === 'exhausted');
    const totalDownloads = userLinks.reduce((sum, l) => sum + l.downloadCount, 0);
    const storageUsedBytes = activeFiles.reduce((sum, f) => sum + f.envelope.ciphertextSizeBytes, 0);

    const oneDayAgo = Date.now() - 24 * 60 * 60 * 1000;
    const failedAttempts24h = userAudits.filter(
      (a) =>
        new Date(a.timestamp).getTime() >= oneDayAgo &&
        (a.action === 'download_failed_password' ||
          a.action === 'download_blocked_rate_limit' ||
          a.action === 'auth_login_failed'),
    ).length;

    // Build 7-day activity series from real audit records
    const activitySeries: DashboardData['activitySeries'] = [];
    for (let i = 6; i >= 0; i--) {
      const dayStart = new Date();
      dayStart.setHours(0, 0, 0, 0);
      dayStart.setDate(dayStart.getDate() - i);
      const dayEnd = new Date(dayStart);
      dayEnd.setDate(dayEnd.getDate() + 1);

      const label = dayStart.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
      let downloads = 0;
      let blocked = 0;
      let uploads = 0;

      for (const ev of userAudits) {
        const ts = new Date(ev.timestamp).getTime();
        if (ts >= dayStart.getTime() && ts < dayEnd.getTime()) {
          if (ev.action === 'download_success') downloads++;
          if (ev.action === 'file_uploaded') uploads++;
          if (
            ev.action === 'download_failed_password' ||
            ev.action === 'download_blocked_expired' ||
            ev.action === 'download_blocked_limit' ||
            ev.action === 'download_blocked_rate_limit' ||
            ev.action === 'file_upload_blocked'
          ) {
            blocked++;
          }
        }
      }
      activitySeries.push({ label, downloads, blocked, uploads });
    }

    // Storage by extension
    const typeMap = new Map<string, { bytes: number; count: number }>();
    for (const f of activeFiles) {
      const key = f.extension.replace(/^\./, '').toUpperCase() || 'FILE';
      const current = typeMap.get(key) ?? { bytes: 0, count: 0 };
      current.bytes += f.envelope.ciphertextSizeBytes;
      current.count += 1;
      typeMap.set(key, current);
    }
    const storageByType = Array.from(typeMap.entries())
      .map(([type, data]) => ({ type, ...data }))
      .sort((a, b) => b.bytes - a.bytes);

    const suspiciousAlerts = userAudits
      .filter((a) => a.severity === 'warning' || a.severity === 'critical')
      .slice(0, 6)
      .map((a) => this.toAuditView(a));

    const expiringSoon = activeLinks
      .slice()
      .sort((a, b) => new Date(a.expiresAt).getTime() - new Date(b.expiresAt).getTime())
      .slice(0, 4)
      .map((l) => this.toLinkView(l));

    return {
      metrics: {
        totalFiles: userFiles.length,
        activeFiles: activeFiles.length,
        destroyedFiles: userFiles.length - activeFiles.length,
        activeLinks: activeLinks.length,
        expiredLinks: expiredLinks.length,
        revokedLinks: revokedLinks.length,
        totalDownloads,
        failedAttempts24h,
        storageUsedBytes,
        storageQuotaBytes: DEFAULT_STORAGE_QUOTA_BYTES,
      },
      activitySeries,
      storageByType,
      recentEvents: userAudits.slice(0, 8).map((a) => this.toAuditView(a)),
      suspiciousAlerts,
      expiringSoon,
    };
  }

  /**
   * Seeds realistic AES-256-GCM encrypted sample documents and audit history
   * scoped exclusively to the authenticated user so a fresh workspace demonstrates
   * live encryption, expiry tracking, and suspicious-activity alerts immediately.
   */
  public async seedSampleDataForUser(ownerId: string): Promise<{ createdFiles: number; sampleReceiverTokens: Array<{ label: string; token: string; fileName: string; passphrase: string }> }> {
    const existingSamples = Array.from(this.files.values()).some((f) => f.ownerId === ownerId && f.isSample);
    if (existingSamples) {
      return { createdFiles: 0, sampleReceiverTokens: [] };
    }

    const now = Date.now();
    const hour = 60 * 60 * 1000;
    const day = 24 * hour;
    const samplePassphrase = 'VaultDemo!2026';
    const samplePassHash = await hashPassword(samplePassphrase);

    const sampleDocs = [
      {
        name: 'Q4-Security-Audit-Brief.txt',
        ext: '.txt',
        mime: 'text/plain',
        uploadedAt: new Date(now - 2 * day).toISOString(),
        retentionHours: 168,
        content:
          'SECRETSHARE SAMPLE RECORD — Q4 INTERNAL SECURITY AUDIT BRIEF\n' +
          'Classification: Confidential (Demonstration Artifact)\n\n' +
          '1. Cryptographic Verification\n' +
          '   - Envelope encryption: AES-256-GCM with per-file 256-bit DEK\n' +
          '   - Password hashing: scrypt (N=16384, r=8, p=1) with 128-bit random salt\n' +
          '   - Integrity: GCM 128-bit auth tag + SHA-256 plaintext verification\n\n' +
          '2. Findings Summary\n' +
          '   - Zero unencrypted blobs detected in vault storage.\n' +
          '   - Rate limiting verified at 5 failed receiver attempts / 5 min.\n',
      },
      {
        name: 'Incident-Response-Playbook.json',
        ext: '.json',
        mime: 'application/json',
        uploadedAt: new Date(now - 1 * day).toISOString(),
        retentionHours: 120,
        content: JSON.stringify(
          {
            document: 'SecretShare Demonstration Playbook',
            isSample: true,
            controls: ['AES-256-GCM', 'One-Time Download', 'Rate Limiting', 'Audit Logging'],
            escalationMinutes: 15,
            contacts: ['secops@example.invalid', 'incident-lead@example.invalid'],
          },
          null,
          2,
        ),
      },
      {
        name: 'Vendor-Access-Matrix.csv',
        ext: '.csv',
        mime: 'text/csv',
        uploadedAt: new Date(now - 4 * hour).toISOString(),
        retentionHours: 72,
        content:
          'Vendor,Data Scope,Link Policy,Max Downloads,Status\n' +
          'Northstar Legal,NDA Draft,24h Expiry,1,Active\n' +
          'Helios Compliance,SOC2 Evidence,1h Expiry,2,Active\n' +
          'Atlas Cloud Audit,Network Diagram,5m One-Time,1,Expired\n',
      },
    ];

    const createdFileIds: string[] = [];
    for (const doc of sampleDocs) {
      const fileId = `fil_${crypto.randomBytes(10).toString('hex')}`;
      const plaintext = Buffer.from(doc.content, 'utf8');
      const { ciphertext, envelope } = encryptFileEnvelope(plaintext, fileId, ownerId);
      this.writeEncryptedBlob(fileId, ciphertext);

      const record: FileRecord = {
        id: fileId,
        ownerId,
        originalName: doc.name,
        extension: doc.ext,
        mimeType: doc.mime,
        sizeBytes: plaintext.length,
        status: 'active',
        uploadedAt: doc.uploadedAt,
        retentionExpiresAt: new Date(now + doc.retentionHours * hour).toISOString(),
        destroyedAt: null,
        destroyReason: null,
        envelope,
        isSample: true,
      };
      this.files.set(fileId, record);
      createdFileIds.push(fileId);

      this.logAudit({
        ownerId,
        action: 'file_uploaded',
        severity: 'info',
        summary: `Encrypted sample file stored using AES-256-GCM envelope.`,
        targetName: doc.name,
        ipMasked: '127.0.0.x',
        detail: `SHA-256 ${envelope.sha256Hex.slice(0, 12)}… · ${ciphertext.length} bytes encrypted.`,
        timestamp: doc.uploadedAt,
        isSample: true,
      });
    }

    const sampleReceiverTokens: Array<{ label: string; token: string; fileName: string; passphrase: string }> = [];

    // Active link 1 (multi-download 24h)
    const tok1 = generateOpaqueToken(24);
    const link1: LinkRecord = {
      id: `lnk_${crypto.randomBytes(8).toString('hex')}`,
      ownerId,
      fileId: createdFileIds[0],
      tokenHash: tok1.tokenHash,
      tokenPrefix: tok1.tokenPrefix,
      label: 'External Auditor Review (Sample)',
      passwordHash: samplePassHash,
      status: 'active',
      createdAt: new Date(now - 3 * hour).toISOString(),
      expiresAt: new Date(now + 24 * hour).toISOString(),
      maxDownloads: 3,
      downloadCount: 1,
      oneTime: false,
      selfDestructOnExhaust: false,
      lastAccessedAt: new Date(now - 90 * 60 * 1000).toISOString(),
      failedAttempts: 1,
      revokedAt: null,
      isSample: true,
    };
    this.links.set(link1.id, link1);
    this.linksByTokenHash.set(link1.tokenHash, link1.id);
    sampleReceiverTokens.push({
      label: link1.label,
      token: tok1.rawToken,
      fileName: sampleDocs[0].name,
      passphrase: samplePassphrase,
    });

    // Active link 2 (one-time self-destruct)
    const tok2 = generateOpaqueToken(24);
    const link2: LinkRecord = {
      id: `lnk_${crypto.randomBytes(8).toString('hex')}`,
      ownerId,
      fileId: createdFileIds[1],
      tokenHash: tok2.tokenHash,
      tokenPrefix: tok2.tokenPrefix,
      label: 'CISO One-Time Handoff (Sample)',
      passwordHash: samplePassHash,
      status: 'active',
      createdAt: new Date(now - 45 * 60 * 1000).toISOString(),
      expiresAt: new Date(now + 4 * hour).toISOString(),
      maxDownloads: 1,
      downloadCount: 0,
      oneTime: true,
      selfDestructOnExhaust: true,
      lastAccessedAt: null,
      failedAttempts: 0,
      revokedAt: null,
      isSample: true,
    };
    this.links.set(link2.id, link2);
    this.linksByTokenHash.set(link2.tokenHash, link2.id);
    sampleReceiverTokens.push({
      label: link2.label,
      token: tok2.rawToken,
      fileName: sampleDocs[1].name,
      passphrase: samplePassphrase,
    });

    // Expired historical link
    const tok3 = generateOpaqueToken(24);
    const link3: LinkRecord = {
      id: `lnk_${crypto.randomBytes(8).toString('hex')}`,
      ownerId,
      fileId: createdFileIds[2],
      tokenHash: tok3.tokenHash,
      tokenPrefix: tok3.tokenPrefix,
      label: 'Vendor Compliance Window (Sample)',
      passwordHash: samplePassHash,
      status: 'expired',
      createdAt: new Date(now - 2 * day).toISOString(),
      expiresAt: new Date(now - 6 * hour).toISOString(),
      maxDownloads: 2,
      downloadCount: 1,
      oneTime: false,
      selfDestructOnExhaust: true,
      lastAccessedAt: new Date(now - 10 * hour).toISOString(),
      failedAttempts: 3,
      revokedAt: null,
      isSample: true,
    };
    this.links.set(link3.id, link3);
    this.linksByTokenHash.set(link3.tokenHash, link3.id);

    // Realistic historical audit events across past 5 days
    const sampleEvents: Array<Omit<AuditRecord, 'id' | 'ownerId'>> = [
      {
        timestamp: new Date(now - 4 * day + 2 * hour).toISOString(),
        action: 'download_success',
        severity: 'info',
        summary: 'Receiver passed password verification and decrypted file.',
        targetName: 'Vendor-Access-Matrix.csv',
        ipMasked: '198.51.100.x',
        detail: 'Download 1 of 2 completed; SHA-256 tag verified.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 3 * day + 4 * hour).toISOString(),
        action: 'file_upload_blocked',
        severity: 'warning',
        summary: 'Blocked disallowed executable upload attempt (.sh).',
        targetName: 'patch-runner.sh',
        ipMasked: '192.0.2.x',
        detail: 'Rejected by server-side file extension allowlist.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 2 * day + 5 * hour).toISOString(),
        action: 'download_failed_password',
        severity: 'warning',
        summary: 'Failed receiver password attempt on shared link.',
        targetName: 'Vendor-Access-Matrix.csv',
        ipMasked: '203.0.113.x',
        detail: 'Attempt 1 of 5 before sliding-window lockout.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 1 * day + 3 * hour).toISOString(),
        action: 'download_blocked_rate_limit',
        severity: 'critical',
        summary: 'Rate limiter paused repeated failed attempts on expiring link.',
        targetName: 'Vendor-Access-Matrix.csv',
        ipMasked: '203.0.113.x',
        detail: '5 failed attempts detected within 5 minutes. 429 cooldown enforced.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 6 * hour).toISOString(),
        action: 'link_expired',
        severity: 'info',
        summary: 'Temporary sharing link expired and was automatically revoked.',
        targetName: 'Vendor-Access-Matrix.csv',
        ipMasked: 'system',
        detail: 'Configured TTL elapsed; public lookup now returns expired state.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 90 * 60 * 1000).toISOString(),
        action: 'download_success',
        severity: 'info',
        summary: 'Authorized download completed with AES-256-GCM verification.',
        targetName: 'Q4-Security-Audit-Brief.txt',
        ipMasked: '198.51.100.x',
        detail: 'Download 1 of 3 served with Content-Disposition attachment.',
        isSample: true,
      },
      {
        timestamp: new Date(now - 35 * 60 * 1000).toISOString(),
        action: 'download_failed_password',
        severity: 'warning',
        summary: 'Incorrect receiver password entered for active link.',
        targetName: 'Q4-Security-Audit-Brief.txt',
        ipMasked: '203.0.113.x',
        detail: 'Single mismatch recorded; link remains active.',
        isSample: true,
      },
    ];

    for (const ev of sampleEvents) {
      this.logAudit({ ownerId, ...ev });
    }

    this.logAudit({
      ownerId,
      action: 'samples_loaded',
      severity: 'info',
      summary: 'Loaded 3 encrypted sample files for demonstration.',
      targetName: 'Sample Vault Pack',
      ipMasked: 'system',
      detail: 'Sample files use real AES-256-GCM encryption on this server.',
      isSample: true,
    });

    this.audits.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
    this.persistNow();

    return { createdFiles: createdFileIds.length, sampleReceiverTokens };
  }
}
