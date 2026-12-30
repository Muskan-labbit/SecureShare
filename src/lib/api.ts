import type {
  AuditEventView,
  CreatedLinkResult,
  DashboardData,
  PublicShareInfo,
  SecurityPosture,
  SecuritySettings,
  ShareLinkView,
  StoredFileView,
  UserProfile,
} from '../types';

export interface SampleTokenHint {
  label: string;
  token: string;
  fileName: string;
  passphrase: string;
}

export class ApiError extends Error {
  public status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  token?: string | null,
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(path, { ...options, headers });
  const text = await response.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = { error: 'Unexpected server response.' };
    }
  }
  if (!response.ok) {
    throw new ApiError(
      typeof data.error === 'string' ? data.error : `Request failed (${response.status}).`,
      response.status,
    );
  }
  return data as T;
}

export const api = {
  register(payload: { name: string; email: string; password: string; includeSamples: boolean }) {
    return requestJson<{
      token: string;
      expiresAt: string;
      user: UserProfile;
      sampleLinks: SampleTokenHint[];
    }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  login(payload: { email: string; password: string }) {
    return requestJson<{
      token: string;
      expiresAt: string;
      user: UserProfile;
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  logout(token: string) {
    return requestJson<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }, token);
  },

  me(token: string) {
    return requestJson<{ user: UserProfile }>('/api/auth/me', { method: 'GET' }, token);
  },

  dashboard(token: string) {
    return requestJson<DashboardData>('/api/dashboard', { method: 'GET' }, token);
  },

  files(token: string) {
    return requestJson<{ files: StoredFileView[] }>('/api/files', { method: 'GET' }, token);
  },

  seedSamples(token: string) {
    return requestJson<{ createdFiles: number; sampleReceiverTokens: SampleTokenHint[] }>(
      '/api/files/seed-samples',
      { method: 'POST' },
      token,
    );
  },

  uploadFileWithProgress(
    token: string,
    file: File,
    retentionHours: number,
    onProgress: (percent: number) => void,
  ): Promise<{ file: StoredFileView }> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const formData = new FormData();
      formData.append('file', file);
      formData.append('retentionHours', String(retentionHours));

      xhr.open('POST', '/api/files/upload');
      xhr.setRequestHeader('Authorization', `Bearer ${token}`);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) {
          const pct = Math.min(99, Math.round((event.loaded / event.total) * 100));
          onProgress(pct);
        }
      };

      xhr.onload = () => {
        let parsed: Record<string, unknown> = {};
        try {
          parsed = JSON.parse(xhr.responseText || '{}') as Record<string, unknown>;
        } catch {
          parsed = {};
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          onProgress(100);
          resolve(parsed as { file: StoredFileView });
        } else {
          reject(
            new ApiError(
              typeof parsed.error === 'string' ? parsed.error : `Upload failed (${xhr.status}).`,
              xhr.status,
            ),
          );
        }
      };

      xhr.onerror = () => reject(new ApiError('Network error during encrypted upload.', 0));
      xhr.send(formData);
    });
  },

  deleteFile(token: string, fileId: string) {
    return requestJson<{ file: StoredFileView }>(
      `/api/files/${encodeURIComponent(fileId)}`,
      { method: 'DELETE' },
      token,
    );
  },

  links(token: string) {
    return requestJson<{ links: ShareLinkView[] }>('/api/links', { method: 'GET' }, token);
  },

  createLink(
    token: string,
    payload: {
      fileId: string;
      label: string;
      expiresInMinutes: number;
      maxDownloads: number;
      oneTime: boolean;
      selfDestructOnExhaust: boolean;
      password: string;
    },
  ) {
    return requestJson<CreatedLinkResult>(
      '/api/links',
      { method: 'POST', body: JSON.stringify(payload) },
      token,
    );
  },

  revokeLink(token: string, linkId: string) {
    return requestJson<{ link: ShareLinkView }>(
      `/api/links/${encodeURIComponent(linkId)}/revoke`,
      { method: 'POST' },
      token,
    );
  },

  deleteLink(token: string, linkId: string) {
    return requestJson<{ ok: boolean }>(
      `/api/links/${encodeURIComponent(linkId)}`,
      { method: 'DELETE' },
      token,
    );
  },

  audit(token: string, severity: string, q: string) {
    const params = new URLSearchParams();
    if (severity && severity !== 'all') params.set('severity', severity);
    if (q.trim()) params.set('q', q.trim());
    return requestJson<{ events: AuditEventView[] }>(
      `/api/audit?${params.toString()}`,
      { method: 'GET' },
      token,
    );
  },

  updateSettings(token: string, settings: Partial<SecuritySettings>) {
    return requestJson<{ user: UserProfile }>(
      '/api/settings',
      { method: 'PATCH', body: JSON.stringify(settings) },
      token,
    );
  },

  securityPosture(token: string) {
    return requestJson<SecurityPosture>('/api/security/posture', { method: 'GET' }, token);
  },

  async getPublicShare(shareToken: string): Promise<PublicShareInfo> {
    const response = await fetch(`/api/share/${encodeURIComponent(shareToken)}`, {
      method: 'GET',
    });
    const text = await response.text();
    try {
      const parsed = JSON.parse(text || '{}') as PublicShareInfo;
      if (parsed && typeof parsed.status === 'string') {
        return parsed;
      }
    } catch {
      // Fallback below
    }
    if (!response.ok) {
      return { status: 'not_found', message: 'This sharing link is unavailable.' };
    }
    return { status: 'not_found', message: 'Unexpected server response.' };
  },

  async verifyAndDownload(
    shareToken: string,
    password: string,
  ): Promise<{
    blob: Blob;
    fileName: string;
    sha256Prefix: string;
    destroyed: boolean;
    remaining: number;
  }> {
    const response = await fetch(`/api/share/${encodeURIComponent(shareToken)}/verify-download`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });

    if (!response.ok) {
      let message = `Access denied (${response.status}).`;
      try {
        const data = (await response.json()) as { error?: string };
        if (typeof data.error === 'string') message = data.error;
      } catch {
        // Fallback generic message
      }
      throw new ApiError(message, response.status);
    }

    const blob = await response.blob();
    const fileName = decodeURIComponent(response.headers.get('X-SecretShare-Filename') || 'decrypted-file');
    const sha256Prefix = response.headers.get('X-SecretShare-SHA256') || '';
    const destroyed = response.headers.get('X-SecretShare-Destroyed') === 'true';
    const remaining = Number(response.headers.get('X-SecretShare-Remaining') || '0');
    return { blob, fileName, sha256Prefix, destroyed, remaining };
  },
};
