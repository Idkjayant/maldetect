import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import express, {type NextFunction, type Request, type Response} from 'express';
import multer from 'multer';
import {createServer as createViteServer} from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const PORT = Number(process.env.PORT || 3000);

const HASH_RE = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const URL_ID_RE = /^[A-Za-z0-9_-]{4,512}$/;
const ANALYSIS_ID_RE = /^[A-Za-z0-9_=-]{4,256}$/;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 32 * 1024 * 1024, // 32 MB direct VirusTotal /files upload limit
    files: 1,
  },
});

function getVtApiKey(): string | null {
  const key = process.env.VIRUSTOTAL_API_KEY?.trim();
  return key && key.length > 0 ? key : null;
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::') {
    return true;
  }
  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    return isPrivateOrLoopbackIp(lower.slice(7));
  }
  const parts = lower.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function validateExternalUrl(rawInput: string): {ok: true; url: string} | {ok: false; reason: string} {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    return {ok: false, reason: 'URL must be between 1 and 2048 characters.'};
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {ok: false, reason: 'Invalid URL format. Include http:// or https://.'};
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {ok: false, reason: 'Only http:// and https:// URLs are supported.'};
  }
  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    return {ok: false, reason: 'Local or internal hostnames cannot be scanned.'};
  }
  if (net.isIP(hostname) !== 0 && isPrivateOrLoopbackIp(hostname)) {
    return {ok: false, reason: 'Private, loopback, or link-local IP addresses cannot be scanned.'};
  }
  return {ok: true, url: parsed.toString()};
}

function encodeVtUrlId(targetUrl: string): string {
  return Buffer.from(targetUrl, 'utf8').toString('base64url');
}

async function vtRequest(
  vtPath: string,
  apiKey: string,
  init: RequestInit = {},
): Promise<{status: number; ok: boolean; body: unknown}> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 25000);
  try {
    const headers = new Headers(init.headers);
    headers.set('x-apikey', apiKey);
    headers.set('Accept', 'application/json');

    const response = await fetch(`${VT_BASE_URL}${vtPath}`, {
      ...init,
      headers,
      signal: controller.signal,
    });

    const text = await response.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = {raw: text};
    }

    return {
      status: response.status,
      ok: response.ok,
      body: parsed,
    };
  } finally {
    clearTimeout(timeout);
  }
}

function isAlreadyBeingSubmittedError(status: number, body: unknown): boolean {
  if (status === 409) return true;
  if (typeof body !== 'object' || body === null || !('error' in body)) {
    return false;
  }
  const vtErr = (body as {error?: {code?: string; message?: string}}).error;
  const code = (vtErr?.code || '').toLowerCase();
  const message = (vtErr?.message || '').toLowerCase();
  return (
    code === 'alreadyexistserror' ||
    message.includes('already being submitted') ||
    message.includes('already in queue')
  );
}

function sendVtError(res: Response, status: number, body: unknown) {
  const vtErr =
    typeof body === 'object' && body !== null && 'error' in body
      ? (body as {error?: {code?: string; message?: string}}).error
      : undefined;

  if (status === 401 || status === 403) {
    return res.status(status).json({
      error: 'VIRUSTOTAL_AUTH_ERROR',
      message:
        vtErr?.message ||
        'VirusTotal rejected the API key. Check VIRUSTOTAL_API_KEY in Settings -> Secrets.',
    });
  }
  if (status === 404) {
    return res.status(404).json({
      error: 'NOT_FOUND',
      message: vtErr?.message || 'No matching record was found in VirusTotal.',
    });
  }
  if (status === 429) {
    return res.status(429).json({
      error: 'QUOTA_EXCEEDED',
      message:
        vtErr?.message ||
        'VirusTotal API rate limit or daily quota reached. Wait a moment and retry.',
    });
  }
  return res.status(status >= 400 ? status : 502).json({
    error: vtErr?.code || 'UPSTREAM_ERROR',
    message: vtErr?.message || 'VirusTotal returned an unexpected error.',
  });
}

function requireApiKey(res: Response): string | null {
  const apiKey = getVtApiKey();
  if (!apiKey) {
    res.status(503).json({
      error: 'VIRUSTOTAL_API_KEY_MISSING',
      message:
        'VIRUSTOTAL_API_KEY is not configured on the server. Add it in Settings -> Secrets to enable live VirusTotal lookups and scans.',
    });
    return null;
  }
  return apiKey;
}

function classifyIndicator(raw: string):
  | {kind: 'hash'; value: string}
  | {kind: 'ip'; value: string}
  | {kind: 'domain'; value: string}
  | {kind: 'url'; value: string}
  | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (HASH_RE.test(trimmed)) {
    return {kind: 'hash', value: trimmed.toLowerCase()};
  }
  if (net.isIP(trimmed) !== 0) {
    return {kind: 'ip', value: trimmed};
  }
  if (/^https?:\/\//i.test(trimmed)) {
    const check = validateExternalUrl(trimmed);
    if (check.ok) {
      return {kind: 'url', value: check.url};
    }
    return null;
  }
  if (DOMAIN_RE.test(trimmed)) {
    return {kind: 'domain', value: trimmed.toLowerCase()};
  }
  return null;
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({limit: '1mb'}));

  app.get('/api/vt/status', (_req: Request, res: Response) => {
    res.json({
      configured: Boolean(getVtApiKey()),
      upstream: 'https://www.virustotal.com/api/v3',
    });
  });

  app.get('/api/vt/search', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const query = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    const classified = classifyIndicator(query);
    if (!classified) {
      return res.status(400).json({
        error: 'INVALID_INDICATOR',
        message:
          'Enter a valid MD5/SHA-1/SHA-256 hash, https:// URL, domain name, or IP address.',
      });
    }

    try {
      if (classified.kind === 'hash') {
        const result = await vtRequest(
          `/files/${encodeURIComponent(classified.value)}`,
          apiKey,
        );
        if (!result.ok) return sendVtError(res, result.status, result.body);
        return res.json({indicatorType: 'file', query: classified.value, report: result.body});
      }

      if (classified.kind === 'ip') {
        if (isPrivateOrLoopbackIp(classified.value)) {
          return res.status(400).json({
            error: 'PRIVATE_IP',
            message: 'Private or loopback IP addresses are not indexed in VirusTotal.',
          });
        }
        const result = await vtRequest(
          `/ip_addresses/${encodeURIComponent(classified.value)}`,
          apiKey,
        );
        if (!result.ok) return sendVtError(res, result.status, result.body);
        return res.json({
          indicatorType: 'ip_address',
          query: classified.value,
          report: result.body,
        });
      }

      if (classified.kind === 'domain') {
        const result = await vtRequest(
          `/domains/${encodeURIComponent(classified.value)}`,
          apiKey,
        );
        if (!result.ok) return sendVtError(res, result.status, result.body);
        return res.json({indicatorType: 'domain', query: classified.value, report: result.body});
      }

      // URL lookup first; if not found (404), submit it for scanning and return analysis ID
      const urlId = encodeVtUrlId(classified.value);
      const lookup = await vtRequest(`/urls/${encodeURIComponent(urlId)}`, apiKey);
      if (lookup.ok) {
        return res.json({
          indicatorType: 'url',
          query: classified.value,
          urlId,
          report: lookup.body,
        });
      }

      if (lookup.status === 404) {
        const formBody = new URLSearchParams({url: classified.value});
        const submit = await vtRequest('/urls', apiKey, {
          method: 'POST',
          headers: {'Content-Type': 'application/x-www-form-urlencoded'},
          body: formBody.toString(),
        });
        if (!submit.ok) {
          if (isAlreadyBeingSubmittedError(submit.status, submit.body)) {
            const retryLookup = await vtRequest(`/urls/${encodeURIComponent(urlId)}`, apiKey);
            if (retryLookup.ok) {
              return res.json({
                indicatorType: 'url',
                query: classified.value,
                urlId,
                report: retryLookup.body,
              });
            }
            if (retryLookup.status === 404) {
              return res.status(202).json({
                indicatorType: 'url',
                query: classified.value,
                urlId,
                pending: true,
                pendingLookup: true,
              });
            }
          }
          return sendVtError(res, submit.status, submit.body);
        }
        return res.status(202).json({
          indicatorType: 'url',
          query: classified.value,
          urlId,
          pending: true,
          analysis: submit.body,
        });
      }

      return sendVtError(res, lookup.status, lookup.body);
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to reach VirusTotal API. Please try again.',
      });
    }
  });

  app.get('/api/vt/files/:hash', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const hash = String(req.params.hash || '').trim();
    if (!HASH_RE.test(hash)) {
      return res.status(400).json({
        error: 'INVALID_HASH',
        message: 'Provide a valid MD5 (32), SHA-1 (40), or SHA-256 (64) hexadecimal hash.',
      });
    }

    try {
      const result = await vtRequest(`/files/${encodeURIComponent(hash.toLowerCase())}`, apiKey);
      if (!result.ok) return sendVtError(res, result.status, result.body);
      return res.json({indicatorType: 'file', query: hash.toLowerCase(), report: result.body});
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to reach VirusTotal API.',
      });
    }
  });

  app.post('/api/vt/files/scan', (req: Request, res: Response, next: NextFunction) => {
    upload.single('file')(req, res, async (err: unknown) => {
      if (err) {
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
          return res.status(413).json({
            error: 'FILE_TOO_LARGE',
            message: 'File exceeds the 32 MB direct upload limit.',
          });
        }
        return res.status(400).json({
          error: 'UPLOAD_ERROR',
          message: 'Invalid multipart file upload.',
        });
      }

      const apiKey = requireApiKey(res);
      if (!apiKey) return;

      if (!req.file) {
        return res.status(400).json({
          error: 'MISSING_FILE',
          message: 'Select a file to upload to VirusTotal.',
        });
      }

      try {
        const sha256 = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
        const safeName = path.basename(req.file.originalname || 'artifact.bin');
        const form = new FormData();
        const bytes = new Uint8Array(req.file.buffer);
        form.append('file', new Blob([bytes]), safeName);

        const result = await vtRequest('/files', apiKey, {
          method: 'POST',
          body: form,
        });
        if (!result.ok) {
          if (isAlreadyBeingSubmittedError(result.status, result.body)) {
            const existing = await vtRequest(`/files/${encodeURIComponent(sha256)}`, apiKey);
            if (existing.ok) {
              return res.json({
                indicatorType: 'file',
                query: sha256,
                fileName: safeName,
                fileSize: req.file.size,
                report: existing.body,
              });
            }
            if (existing.status === 404) {
              return res.status(202).json({
                indicatorType: 'file',
                query: sha256,
                fileName: safeName,
                fileSize: req.file.size,
                pending: true,
                pendingLookup: true,
              });
            }
          }
          return sendVtError(res, result.status, result.body);
        }

        return res.status(202).json({
          indicatorType: 'file',
          query: sha256,
          fileName: safeName,
          fileSize: req.file.size,
          pending: true,
          analysis: result.body,
        });
      } catch (uploadErr) {
        return next(uploadErr);
      }
    });
  });

  app.post('/api/vt/urls/scan', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const check = validateExternalUrl(rawUrl);
    if (!check.ok) {
      return res.status(400).json({
        error: 'INVALID_URL',
        message: check.reason,
      });
    }

    try {
      const urlId = encodeVtUrlId(check.url);
      const formBody = new URLSearchParams({url: check.url});
      const result = await vtRequest('/urls', apiKey, {
        method: 'POST',
        headers: {'Content-Type': 'application/x-www-form-urlencoded'},
        body: formBody.toString(),
      });

      if (!result.ok) {
        if (isAlreadyBeingSubmittedError(result.status, result.body)) {
          const existing = await vtRequest(`/urls/${encodeURIComponent(urlId)}`, apiKey);
          if (existing.ok) {
            return res.json({
              indicatorType: 'url',
              query: check.url,
              urlId,
              report: existing.body,
            });
          }
          if (existing.status === 404) {
            return res.status(202).json({
              indicatorType: 'url',
              query: check.url,
              urlId,
              pending: true,
              pendingLookup: true,
            });
          }
        }
        return sendVtError(res, result.status, result.body);
      }

      return res.status(202).json({
        indicatorType: 'url',
        query: check.url,
        urlId,
        pending: true,
        analysis: result.body,
      });
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to submit URL to VirusTotal.',
      });
    }
  });

  app.get('/api/vt/urls/:id', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const id = String(req.params.id || '').trim();
    if (!URL_ID_RE.test(id)) {
      return res.status(400).json({
        error: 'INVALID_URL_ID',
        message: 'Invalid VirusTotal URL identifier.',
      });
    }

    try {
      const result = await vtRequest(`/urls/${encodeURIComponent(id)}`, apiKey);
      if (!result.ok) return sendVtError(res, result.status, result.body);
      return res.json({indicatorType: 'url', query: id, urlId: id, report: result.body});
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to retrieve URL report from VirusTotal.',
      });
    }
  });

  app.get('/api/vt/domains/:domain', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const domain = String(req.params.domain || '').trim().toLowerCase();
    if (!DOMAIN_RE.test(domain)) {
      return res.status(400).json({
        error: 'INVALID_DOMAIN',
        message: 'Provide a valid domain name (e.g. example.com).',
      });
    }

    try {
      const result = await vtRequest(`/domains/${encodeURIComponent(domain)}`, apiKey);
      if (!result.ok) return sendVtError(res, result.status, result.body);
      return res.json({indicatorType: 'domain', query: domain, report: result.body});
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to retrieve domain report from VirusTotal.',
      });
    }
  });

  app.get('/api/vt/ip/:ip', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const ip = String(req.params.ip || '').trim();
    if (net.isIP(ip) === 0 || isPrivateOrLoopbackIp(ip)) {
      return res.status(400).json({
        error: 'INVALID_IP',
        message: 'Provide a valid public IPv4 or IPv6 address.',
      });
    }

    try {
      const result = await vtRequest(`/ip_addresses/${encodeURIComponent(ip)}`, apiKey);
      if (!result.ok) return sendVtError(res, result.status, result.body);
      return res.json({indicatorType: 'ip_address', query: ip, report: result.body});
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to retrieve IP address report from VirusTotal.',
      });
    }
  });

  app.get('/api/vt/analyses/:id', async (req: Request, res: Response) => {
    const apiKey = requireApiKey(res);
    if (!apiKey) return;

    const id = String(req.params.id || '').trim();
    if (!ANALYSIS_ID_RE.test(id)) {
      return res.status(400).json({
        error: 'INVALID_ANALYSIS_ID',
        message: 'Invalid VirusTotal analysis ID.',
      });
    }

    try {
      const result = await vtRequest(`/analyses/${encodeURIComponent(id)}`, apiKey);
      if (!result.ok) return sendVtError(res, result.status, result.body);
      return res.json({analysis: result.body});
    } catch {
      return res.status(502).json({
        error: 'NETWORK_ERROR',
        message: 'Failed to poll VirusTotal analysis status.',
      });
    }
  });

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({error: 'NOT_FOUND', message: 'API route not found.'});
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Internal server error.';
    res.status(500).json({error: 'INTERNAL_ERROR', message});
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output missing. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`MALDETECT server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
