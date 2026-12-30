import crypto from 'node:crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import multer from 'multer';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import type { PublicShareInfo, SecurityPosture } from './src/types';
import {
  decryptFileEnvelope,
  encryptFileEnvelope,
  generateOpaqueToken,
  getMasterKeyMeta,
  hashPassword,
  initMasterKey,
  verifyPassword,
} from './server/crypto';
import {
  ALLOWED_EXTENSIONS,
  HARD_MAX_UPLOAD_BYTES,
  HARD_MAX_UPLOAD_MB,
  SlidingWindowRateLimiter,
  checkPasswordStrength,
  maskIpAddress,
  sanitizeDisplayFilename,
  validateUploadFileType,
} from './server/security';
import { DEFAULT_SETTINGS, VaultStore, type UserRecord } from './server/store';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

initMasterKey();
const store = new VaultStore();
const rateLimiter = new SlidingWindowRateLimiter();

// Run automatic link expiration and file retention shredding every 15 seconds.
const sweepInterval = setInterval(() => {
  store.runSelfDestructSweep();
  rateLimiter.cleanup();
}, 15_000);
sweepInterval.unref();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: HARD_MAX_UPLOAD_BYTES,
    files: 1,
  },
});

interface AuthenticatedRequest extends Request {
  user?: UserRecord;
  bearerToken?: string;
}

function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function parseBearer(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token.length >= 16 ? token : null;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const token = parseBearer(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }
  const user = store.getSessionUser(token);
  if (!user) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.user = user;
  req.bearerToken = token;
  next();
}

const registerSchema = z.object({
  name: z.string().trim().min(2, 'Full name must be at least 2 characters.').max(80),
  email: z.string().trim().email('Enter a valid email address.').max(120),
  password: z.string().min(10, 'Password must be at least 10 characters.').max(128),
  includeSamples: z.boolean().optional(),
});

const loginSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.').max(120),
  password: z.string().min(1, 'Password is required.').max(128),
});

const createLinkSchema = z.object({
  fileId: z.string().trim().min(8).max(64),
  label: z.string().trim().min(1, 'Enter a label for this link.').max(90),
  expiresInMinutes: z.number().int().min(1).max(60 * 24 * 30),
  maxDownloads: z.number().int().min(1).max(500),
  oneTime: z.boolean(),
  selfDestructOnExhaust: z.boolean(),
  password: z.string().min(6, 'Receiver password must be at least 6 characters.').max(128),
});

const verifyDownloadSchema = z.object({
  password: z.string().min(1, 'Enter the receiver password.').max(128),
});

const settingsSchema = z.object({
  defaultExpiryMinutes: z.number().int().min(5).max(60 * 24 * 30).optional(),
  defaultMaxDownloads: z.number().int().min(1).max(100).optional(),
  autoDeleteAfterExhaust: z.boolean().optional(),
  autoDeleteAfterExpiry: z.boolean().optional(),
  retentionHours: z.number().int().min(1).max(24 * 90).optional(),
  maxUploadSizeMb: z.number().int().min(1).max(HARD_MAX_UPLOAD_MB).optional(),
  sessionTimeoutHours: z.number().int().min(1).max(72).optional(),
  requireStrongReceiverPassword: z.boolean().optional(),
  alertThresholdFailedAttempts: z.number().int().min(1).max(10).optional(),
});

function buildShareUrl(req: Request, rawToken: string): string {
  const configured = process.env.APP_URL?.trim();
  if (configured && configured.startsWith('http') && !configured.includes('MY_APP_URL')) {
    return `${configured.replace(/\/$/, '')}/s/${rawToken}`;
  }
  const proto = (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() || req.protocol || 'https';
  const host = (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() || req.get('host') || `localhost:${PORT}`;
  return `${proto}://${host}/s/${rawToken}`;
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  // Security headers (omitting X-Frame-Options so AI Studio preview iframe works cleanly)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  app.use(express.json({ limit: '1mb' }));

  // --- Auth Routes ---
  app.post('/api/auth/register', async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const ipMasked = maskIpAddress(ip);
    const limit = rateLimiter.check(`register:${ip}`, 12, 15 * 60 * 1000);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      res.status(429).json({ error: `Too many registration attempts. Try again in ${limit.retryAfterSec}s.` });
      return;
    }

    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid registration details.' });
      return;
    }

    const { name, email, password, includeSamples } = parsed.data;
    const strength = checkPasswordStrength(password);
    if (!strength.valid) {
      res.status(400).json({ error: `Password is too weak. ${strength.issues.join(' ')}` });
      return;
    }

    if (store.findUserByEmail(email)) {
      rateLimiter.record(`register:${ip}`, 15 * 60 * 1000);
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    rateLimiter.record(`register:${ip}`, 15 * 60 * 1000);
    const userId = `usr_${crypto.randomBytes(10).toString('hex')}`;
    const passwordHash = await hashPassword(password);
    const user: UserRecord = {
      id: userId,
      name,
      email: email.toLowerCase(),
      role: 'Security Owner',
      passwordHash,
      createdAt: new Date().toISOString(),
      settings: { ...DEFAULT_SETTINGS },
    };

    store.users.set(userId, user);
    store.logAudit({
      ownerId: userId,
      action: 'auth_register',
      severity: 'info',
      summary: 'New SecretShare account registered with scrypt password hash.',
      targetName: user.email,
      ipMasked,
      detail: 'Unique 128-bit random salt generated.',
    });

    let sampleLinks: Array<{ label: string; token: string; fileName: string; passphrase: string }> = [];
    if (includeSamples !== false) {
      const seeded = await store.seedSampleDataForUser(userId);
      sampleLinks = seeded.sampleReceiverTokens;
    }

    const session = store.createSession(userId, user.settings.sessionTimeoutHours);
    store.persistNow();

    res.status(201).json({
      token: session.rawToken,
      expiresAt: new Date(session.expiresAt).toISOString(),
      user: store.toUserProfile(user),
      sampleLinks,
    });
  });

  app.post('/api/auth/login', async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const ipMasked = maskIpAddress(ip);
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid login credentials.' });
      return;
    }

    const { email, password } = parsed.data;
    const rateKey = `login:${ip}:${email.toLowerCase()}`;
    const limit = rateLimiter.check(rateKey, 6, 5 * 60 * 1000);
    const existing = store.findUserByEmail(email);

    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      if (existing) {
        store.logAudit({
          ownerId: existing.id,
          action: 'auth_rate_limited',
          severity: 'critical',
          summary: 'Login temporarily locked after repeated failed attempts.',
          targetName: existing.email,
          ipMasked,
          detail: `Retry permitted after ${limit.retryAfterSec} seconds.`,
        });
      }
      res.status(429).json({
        error: `Too many failed sign-in attempts. Locked for ${limit.retryAfterSec} seconds.`,
      });
      return;
    }

    if (!existing) {
      rateLimiter.record(rateKey, 5 * 60 * 1000);
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const valid = await verifyPassword(password, existing.passwordHash);
    if (!valid) {
      rateLimiter.record(rateKey, 5 * 60 * 1000);
      store.logAudit({
        ownerId: existing.id,
        action: 'auth_login_failed',
        severity: 'warning',
        summary: 'Failed sign-in attempt rejected (invalid password).',
        targetName: existing.email,
        ipMasked,
        detail: 'Sliding-window rate limiter incremented.',
      });
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    rateLimiter.reset(rateKey);
    const session = store.createSession(existing.id, existing.settings.sessionTimeoutHours);
    store.logAudit({
      ownerId: existing.id,
      action: 'auth_login',
      severity: 'info',
      summary: 'Authenticated session started.',
      targetName: existing.email,
      ipMasked,
      detail: `Session expires after ${existing.settings.sessionTimeoutHours}h.`,
    });

    res.json({
      token: session.rawToken,
      expiresAt: new Date(session.expiresAt).toISOString(),
      user: store.toUserProfile(existing),
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (req.bearerToken) {
      store.deleteSession(req.bearerToken);
    }
    if (req.user) {
      store.logAudit({
        ownerId: req.user.id,
        action: 'auth_logout',
        severity: 'info',
        summary: 'User signed out and bearer session revoked.',
        targetName: req.user.email,
        ipMasked: maskIpAddress(getClientIp(req)),
      });
    }
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({ user: store.toUserProfile(req.user!) });
  });

  // --- Settings & Posture ---
  app.patch('/api/settings', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const parsed = settingsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid settings.' });
      return;
    }
    const user = req.user!;
    user.settings = { ...user.settings, ...parsed.data };
    store.logAudit({
      ownerId: user.id,
      action: 'settings_updated',
      severity: 'info',
      summary: 'Security policy settings updated.',
      targetName: user.email,
      ipMasked: maskIpAddress(getClientIp(req)),
      detail: `Retention ${user.settings.retentionHours}h · Default expiry ${user.settings.defaultExpiryMinutes}m`,
    });
    store.persistNow();
    res.json({ user: store.toUserProfile(user) });
  });

  app.get('/api/security/posture', requireAuth, (_req: AuthenticatedRequest, res: Response) => {
    const keyMeta = getMasterKeyMeta();
    const posture: SecurityPosture = {
      encryption: {
        algorithm: 'AES-256-GCM',
        mode: 'Envelope Encryption (unique 256-bit DEK per file)',
        keyWrapping: 'Server KEK wraps each DEK with separate 96-bit IV & AAD',
        masterKeySource: keyMeta.source,
        integrityVerification: '128-bit GCM Auth Tag + SHA-256 plaintext verification',
      },
      authentication: {
        passwordHashing: 'scrypt (N=16384, r=8, p=1, 64-byte output, random 16-byte salt)',
        tokenStorage: 'SHA-256 digest only (raw link tokens never persisted)',
        sessionTransport: 'In-memory Authorization: Bearer token (no localStorage)',
        comparisonMethod: 'crypto.timingSafeEqual',
      },
      protections: [
        {
          name: 'Authenticated file encryption',
          status: 'implemented',
          description: 'Uploaded files are encrypted server-side with AES-256-GCM before writing to disk outside the public web root.',
        },
        {
          name: 'Cryptographic token & expiration checks',
          status: 'implemented',
          description: 'CSPRNG 256-bit tokens are validated server-side against expiration timestamps and download caps before decryption.',
        },
        {
          name: 'Automated self-destruction & shredding',
          status: 'implemented',
          description: 'Background sweeper expires links every 15 seconds and overwrites deleted/exhausted blobs with random bytes before unlinking.',
        },
        {
          name: 'Rate limiting & audit logging',
          status: 'implemented',
          description: 'Sliding-window limits protect login, registration, and receiver passwords while recording suspicious events.',
        },
        {
          name: 'Sample demonstration artifacts',
          status: 'simulated_note',
          description: 'Starter sample files are labeled "Sample". They use real AES-256-GCM encryption on this server, while their historical dates represent realistic presentation activity.',
        },
        {
          name: 'Persistent master key across restarts',
          status: keyMeta.source === 'env' ? 'implemented' : 'simulated_note',
          description:
            keyMeta.source === 'env'
              ? 'MASTER_ENCRYPTION_KEY is supplied through environment configuration.'
              : 'No MASTER_ENCRYPTION_KEY env var is set, so an ephemeral 256-bit key is held in memory for this server runtime. Set MASTER_ENCRYPTION_KEY in Secrets to persist decryption across restarts.',
        },
      ],
      allowedExtensions: [...ALLOWED_EXTENSIONS],
      maxHardLimitMb: HARD_MAX_UPLOAD_MB,
    };
    res.json(posture);
  });

  // --- Dashboard & Audit ---
  app.get('/api/dashboard', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json(store.buildDashboard(req.user!.id));
  });

  app.get('/api/audit', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    store.runSelfDestructSweep();
    const severityFilter = typeof req.query.severity === 'string' ? req.query.severity : 'all';
    const query = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    let events = store.audits.filter((a) => a.ownerId === req.user!.id);
    if (severityFilter !== 'all') {
      events = events.filter((a) => a.severity === severityFilter);
    }
    if (query) {
      events = events.filter(
        (a) =>
          a.summary.toLowerCase().includes(query) ||
          (a.targetName ?? '').toLowerCase().includes(query) ||
          a.action.toLowerCase().includes(query) ||
          (a.detail ?? '').toLowerCase().includes(query),
      );
    }
    res.json({ events: events.slice(0, 300).map((a) => store.toAuditView(a)) });
  });

  // --- File Upload & Management ---
  app.get('/api/files', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    store.runSelfDestructSweep();
    const files = Array.from(store.files.values())
      .filter((f) => f.ownerId === req.user!.id)
      .sort((a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime())
      .map((f) => store.toFileView(f));
    res.json({ files });
  });

  app.post('/api/files/seed-samples', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const result = await store.seedSampleDataForUser(req.user!.id);
    res.json(result);
  });

  app.post(
    '/api/files/upload',
    requireAuth,
    (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      upload.single('file')(req, res, (err: unknown) => {
        if (err) {
          const message =
            err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE'
              ? `File exceeds the maximum allowed size of ${HARD_MAX_UPLOAD_MB} MB.`
              : 'File upload failed validation.';
          store.logAudit({
            ownerId: req.user!.id,
            action: 'file_upload_blocked',
            severity: 'warning',
            summary: message,
            ipMasked: maskIpAddress(getClientIp(req)),
          });
          res.status(400).json({ error: message });
          return;
        }
        next();
      });
    },
    (req: AuthenticatedRequest, res: Response) => {
      const user = req.user!;
      const file = req.file;
      const ipMasked = maskIpAddress(getClientIp(req));

      if (!file || !file.buffer || file.size === 0) {
        res.status(400).json({ error: 'Please select a non-empty file to upload.' });
        return;
      }

      const maxUserBytes = user.settings.maxUploadSizeMb * 1024 * 1024;
      if (file.size > maxUserBytes) {
        store.logAudit({
          ownerId: user.id,
          action: 'file_upload_blocked',
          severity: 'warning',
          summary: `Blocked upload exceeding workspace limit (${user.settings.maxUploadSizeMb} MB).`,
          targetName: sanitizeDisplayFilename(file.originalname),
          ipMasked,
        });
        res.status(400).json({ error: `File exceeds your configured limit of ${user.settings.maxUploadSizeMb} MB.` });
        return;
      }

      const safeName = sanitizeDisplayFilename(file.originalname);
      const validation = validateUploadFileType(safeName);
      if (!validation.ok) {
        store.logAudit({
          ownerId: user.id,
          action: 'file_upload_blocked',
          severity: 'warning',
          summary: validation.reason,
          targetName: safeName,
          ipMasked,
          detail: `Declared MIME: ${file.mimetype || 'unknown'}`,
        });
        res.status(400).json({ error: validation.reason });
        return;
      }

      const retentionRaw = Number(req.body?.retentionHours ?? user.settings.retentionHours);
      const retentionHours = Number.isFinite(retentionRaw)
        ? Math.min(Math.max(1, Math.round(retentionRaw)), 24 * 90)
        : user.settings.retentionHours;

      const fileId = `fil_${crypto.randomBytes(10).toString('hex')}`;
      const { ciphertext, envelope } = encryptFileEnvelope(file.buffer, fileId, user.id);
      store.writeEncryptedBlob(fileId, ciphertext);
      // Best-effort clear of uploaded plaintext buffer
      file.buffer.fill(0);

      const now = Date.now();
      const record = {
        id: fileId,
        ownerId: user.id,
        originalName: safeName,
        extension: validation.extension,
        mimeType: file.mimetype || 'application/octet-stream',
        sizeBytes: file.size,
        status: 'active' as const,
        uploadedAt: new Date(now).toISOString(),
        retentionExpiresAt: new Date(now + retentionHours * 60 * 60 * 1000).toISOString(),
        destroyedAt: null,
        destroyReason: null,
        envelope,
        isSample: false,
      };

      store.files.set(fileId, record);
      store.logAudit({
        ownerId: user.id,
        action: 'file_uploaded',
        severity: 'info',
        summary: 'File validated and encrypted with AES-256-GCM before storage.',
        targetName: safeName,
        ipMasked,
        detail: `Plaintext ${file.size} B -> Ciphertext ${ciphertext.length} B · SHA-256 ${envelope.sha256Hex.slice(0, 12)}…`,
      });
      store.persistNow();

      res.status(201).json({ file: store.toFileView(record) });
    },
  );

  app.delete('/api/files/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const file = store.files.get(req.params.id);
    if (!file || file.ownerId !== req.user!.id) {
      res.status(404).json({ error: 'File not found.' });
      return;
    }
    store.destroyFile(file, 'Manual deletion by sender', false);
    store.persistNow();
    res.json({ file: store.toFileView(file) });
  });

  // --- Temporary Sharing Links ---
  app.get('/api/links', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    store.runSelfDestructSweep();
    const links = Array.from(store.links.values())
      .filter((l) => l.ownerId === req.user!.id)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
      .map((l) => store.toLinkView(l));
    res.json({ links });
  });

  app.post('/api/links', requireAuth, async (req: AuthenticatedRequest, res: Response) => {
    const user = req.user!;
    const parsed = createLinkSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid link settings.' });
      return;
    }

    const { fileId, label, expiresInMinutes, maxDownloads, oneTime, selfDestructOnExhaust, password } = parsed.data;
    const file = store.files.get(fileId);
    if (!file || file.ownerId !== user.id) {
      res.status(404).json({ error: 'Target file not found.' });
      return;
    }
    if (file.status !== 'active' || !store.isFileKeyAvailable(file)) {
      res.status(409).json({ error: 'This file is destroyed or its runtime encryption key is unavailable.' });
      return;
    }

    if (user.settings.requireStrongReceiverPassword && password.length < 8) {
      res.status(400).json({ error: 'Policy requires receiver passwords to be at least 8 characters.' });
      return;
    }

    const { rawToken, tokenHash, tokenPrefix } = generateOpaqueToken(24);
    const passwordHash = await hashPassword(password);
    const now = Date.now();
    const effectiveMax = oneTime ? 1 : maxDownloads;
    const linkId = `lnk_${crypto.randomBytes(8).toString('hex')}`;

    const link = {
      id: linkId,
      ownerId: user.id,
      fileId: file.id,
      tokenHash,
      tokenPrefix,
      label,
      passwordHash,
      status: 'active' as const,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + expiresInMinutes * 60 * 1000).toISOString(),
      maxDownloads: effectiveMax,
      downloadCount: 0,
      oneTime,
      selfDestructOnExhaust,
      lastAccessedAt: null,
      failedAttempts: 0,
      revokedAt: null,
      isSample: false,
    };

    store.links.set(link.id, link);
    store.linksByTokenHash.set(tokenHash, link.id);
    store.logAudit({
      ownerId: user.id,
      action: 'link_created',
      severity: 'info',
      summary: `Temporary sharing link generated (${oneTime ? 'one-time download' : `max ${effectiveMax} downloads`}).`,
      targetName: file.originalName,
      ipMasked: maskIpAddress(getClientIp(req)),
      detail: `Token prefix ${tokenPrefix}… · Expires in ${expiresInMinutes}m · Password protected`,
    });
    store.persistNow();

    res.status(201).json({
      link: store.toLinkView(link),
      shareUrl: buildShareUrl(req, rawToken),
      rawToken,
    });
  });

  app.post('/api/links/:id/revoke', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const link = store.links.get(req.params.id);
    if (!link || link.ownerId !== req.user!.id) {
      res.status(404).json({ error: 'Sharing link not found.' });
      return;
    }
    if (link.status === 'active') {
      link.status = 'revoked';
      link.revokedAt = new Date().toISOString();
      const file = store.files.get(link.fileId);
      store.logAudit({
        ownerId: req.user!.id,
        action: 'link_revoked',
        severity: 'info',
        summary: 'Sharing link manually revoked by sender.',
        targetName: file?.originalName ?? link.label,
        ipMasked: maskIpAddress(getClientIp(req)),
        detail: `Token prefix ${link.tokenPrefix}… invalidated immediately.`,
      });
      store.persistNow();
    }
    res.json({ link: store.toLinkView(link) });
  });

  app.delete('/api/links/:id', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    const link = store.links.get(req.params.id);
    if (!link || link.ownerId !== req.user!.id) {
      res.status(404).json({ error: 'Sharing link not found.' });
      return;
    }
    store.links.delete(link.id);
    store.linksByTokenHash.delete(link.tokenHash);
    store.persistNow();
    res.json({ ok: true });
  });

  // --- Public Receiver Verification & Download (No Owner Auth Required) ---
  app.get('/api/share/:token', (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const lookupLimit = rateLimiter.check(`share_get:${ip}`, 40, 60 * 1000);
    if (!lookupLimit.allowed) {
      res.status(429).json({ status: 'not_found', message: 'Too many requests. Please slow down.' } satisfies PublicShareInfo);
      return;
    }
    rateLimiter.record(`share_get:${ip}`, 60 * 1000);

    store.runSelfDestructSweep();
    const rawToken = req.params.token;
    if (!rawToken || rawToken.length < 16 || rawToken.length > 128) {
      res.status(404).json({ status: 'not_found', message: 'This sharing link is invalid.' } satisfies PublicShareInfo);
      return;
    }

    const tokenHash = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
    const linkId = store.linksByTokenHash.get(tokenHash);
    const link = linkId ? store.links.get(linkId) : undefined;
    if (!link) {
      res.status(404).json({ status: 'not_found', message: 'This sharing link does not exist or has been permanently removed.' } satisfies PublicShareInfo);
      return;
    }

    const file = store.files.get(link.fileId);
    if (!file || file.status === 'destroyed') {
      res.status(410).json({
        status: 'destroyed',
        label: link.label,
        message: 'This file has self-destructed and its encrypted payload has been permanently shredded.',
      } satisfies PublicShareInfo);
      return;
    }

    if (link.status === 'expired' || new Date(link.expiresAt).getTime() <= Date.now()) {
      link.status = 'expired';
      res.status(410).json({
        status: 'expired',
        label: link.label,
        fileName: file.originalName,
        expiresAt: link.expiresAt,
        message: 'This temporary link has expired and access was automatically revoked.',
      } satisfies PublicShareInfo);
      return;
    }

    if (link.status === 'revoked') {
      res.status(410).json({
        status: 'revoked',
        label: link.label,
        message: 'This sharing link was revoked by its sender.',
      } satisfies PublicShareInfo);
      return;
    }

    if (link.status === 'exhausted' || link.downloadCount >= link.maxDownloads) {
      link.status = 'exhausted';
      res.status(410).json({
        status: 'exhausted',
        label: link.label,
        message: 'This link has reached its maximum download limit and is no longer active.',
      } satisfies PublicShareInfo);
      return;
    }

    const payload: PublicShareInfo = {
      status: 'active',
      fileName: file.originalName,
      extension: file.extension,
      sizeBytes: file.sizeBytes,
      algorithm: 'AES-256-GCM',
      sha256Prefix: file.envelope.sha256Hex.slice(0, 16),
      expiresAt: link.expiresAt,
      remainingDownloads: Math.max(0, link.maxDownloads - link.downloadCount),
      maxDownloads: link.maxDownloads,
      oneTime: link.oneTime,
      label: link.label,
      passwordRequired: true,
      isSample: link.isSample,
      keyAvailable: store.isFileKeyAvailable(file),
    };
    res.json(payload);
  });

  app.post('/api/share/:token/verify-download', async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const ipMasked = maskIpAddress(ip);
    store.runSelfDestructSweep();

    const rawToken = req.params.token;
    if (!rawToken || rawToken.length < 16 || rawToken.length > 128) {
      res.status(404).json({ error: 'Invalid sharing link.' });
      return;
    }

    const tokenHash = crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
    const linkId = store.linksByTokenHash.get(tokenHash);
    const link = linkId ? store.links.get(linkId) : undefined;
    if (!link) {
      res.status(404).json({ error: 'This sharing link does not exist or has been removed.' });
      return;
    }

    const file = store.files.get(link.fileId);
    if (!file || file.status === 'destroyed') {
      res.status(410).json({ error: 'This file has self-destructed and can no longer be downloaded.' });
      return;
    }

    if (link.status === 'expired' || new Date(link.expiresAt).getTime() <= Date.now()) {
      link.status = 'expired';
      store.logAudit({
        ownerId: link.ownerId,
        action: 'download_blocked_expired',
        severity: 'warning',
        summary: 'Download attempt blocked because the sharing link expired.',
        targetName: file.originalName,
        ipMasked,
      });
      res.status(410).json({ error: 'This link has expired and access is revoked.' });
      return;
    }

    if (link.status === 'revoked') {
      res.status(410).json({ error: 'This link was revoked by the sender.' });
      return;
    }

    if (link.status === 'exhausted' || link.downloadCount >= link.maxDownloads) {
      link.status = 'exhausted';
      store.logAudit({
        ownerId: link.ownerId,
        action: 'download_blocked_limit',
        severity: 'warning',
        summary: 'Download attempt blocked after reaching maximum limit.',
        targetName: file.originalName,
        ipMasked,
      });
      res.status(410).json({ error: 'Download limit reached. This link is no longer active.' });
      return;
    }

    const failKey = `share_fail:${link.id}:${ip}`;
    const failLimit = rateLimiter.check(failKey, 5, 5 * 60 * 1000);
    if (!failLimit.allowed) {
      res.setHeader('Retry-After', String(failLimit.retryAfterSec));
      store.logAudit({
        ownerId: link.ownerId,
        action: 'download_blocked_rate_limit',
        severity: 'critical',
        summary: 'Receiver download locked by rate limiter after repeated wrong passwords.',
        targetName: file.originalName,
        ipMasked,
        detail: `Cooldown active for ${failLimit.retryAfterSec}s.`,
      });
      res.status(429).json({
        error: `Too many incorrect password attempts. Please wait ${failLimit.retryAfterSec} seconds.`,
      });
      return;
    }

    const parsed = verifyDownloadSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Enter the receiver password.' });
      return;
    }

    const passwordValid = await verifyPassword(parsed.data.password, link.passwordHash);
    if (!passwordValid) {
      rateLimiter.record(failKey, 5 * 60 * 1000);
      link.failedAttempts += 1;
      link.lastAccessedAt = new Date().toISOString();
      const owner = store.users.get(link.ownerId);
      const threshold = owner?.settings.alertThresholdFailedAttempts ?? 3;
      const severity = link.failedAttempts >= threshold ? 'critical' : 'warning';
      store.logAudit({
        ownerId: link.ownerId,
        action: 'download_failed_password',
        severity,
        summary:
          link.failedAttempts >= threshold
            ? `Suspicious activity: ${link.failedAttempts} failed password attempts on link.`
            : 'Failed receiver password attempt on shared link.',
        targetName: file.originalName,
        ipMasked,
        detail: `Token prefix ${link.tokenPrefix}… · Failed count: ${link.failedAttempts}`,
      });
      store.persistNow();
      res.status(401).json({ error: 'Incorrect password. Access denied.' });
      return;
    }

    if (!store.isFileKeyAvailable(file)) {
      res.status(409).json({
        error: 'Encrypted file key is unavailable after server restart (configure MASTER_ENCRYPTION_KEY for cross-restart persistence).',
      });
      return;
    }

    const ciphertext = store.readEncryptedBlob(file.id);
    if (!ciphertext) {
      res.status(410).json({ error: 'Encrypted payload is no longer present on the server.' });
      return;
    }

    let plaintext: Buffer;
    try {
      plaintext = decryptFileEnvelope(ciphertext, file.envelope, file.id, file.ownerId);
    } catch {
      store.logAudit({
        ownerId: link.ownerId,
        action: 'download_blocked_expired',
        severity: 'critical',
        summary: 'AES-256-GCM authentication check failed during decryption.',
        targetName: file.originalName,
        ipMasked,
      });
      res.status(500).json({ error: 'Cryptographic integrity check failed. Download aborted.' });
      return;
    }

    rateLimiter.reset(failKey);
    link.downloadCount += 1;
    link.lastAccessedAt = new Date().toISOString();

    const exhausted = link.downloadCount >= link.maxDownloads;
    if (exhausted) {
      link.status = 'exhausted';
    }

    store.logAudit({
      ownerId: link.ownerId,
      action: 'download_success',
      severity: 'info',
      summary: `Authenticated download decrypted (${link.downloadCount}/${link.maxDownloads}).`,
      targetName: file.originalName,
      ipMasked,
      detail: `AES-256-GCM tag & SHA-256 digest verified.${exhausted ? ' Link exhausted.' : ''}`,
    });

    if (exhausted && link.selfDestructOnExhaust) {
      store.destroyFile(file, 'One-time / max download limit reached', true);
    }
    store.persistNow();

    const safeDownloadName = sanitizeDisplayFilename(file.originalName).replace(/"/g, '');
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-SecretShare-Filename', encodeURIComponent(safeDownloadName));
    res.setHeader('X-SecretShare-SHA256', file.envelope.sha256Hex.slice(0, 16));
    res.setHeader('X-SecretShare-Destroyed', String(exhausted && link.selfDestructOnExhaust));
    res.setHeader('X-SecretShare-Remaining', String(Math.max(0, link.maxDownloads - link.downloadCount)));
    res.send(plaintext);
    plaintext.fill(0);
  });

  // Unknown API route returns JSON 404
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Mount Vite middleware in dev, or serve static build in production
  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output missing.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SecretShare server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SecretShare server:', err);
  process.exit(1);
});
