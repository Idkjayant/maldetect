import type {IndicatorType} from '../types/virustotal';

const HASH_RE = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_SIMPLE_RE = /^[0-9a-fA-F:]+$/;
const DOMAIN_RE =
  /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export async function computeFileSha256(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function detectIndicatorLabel(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

  if (HASH_RE.test(trimmed)) {
    if (trimmed.length === 32) return 'MD5 Hash';
    if (trimmed.length === 40) return 'SHA-1 Hash';
    return 'SHA-256 Hash';
  }
  if (IPV4_RE.test(trimmed) || (trimmed.includes(':') && IPV6_SIMPLE_RE.test(trimmed))) {
    return 'IP Address';
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return 'URL';
      }
    } catch {
      return null;
    }
  }
  if (DOMAIN_RE.test(trimmed)) {
    return 'Domain';
  }
  return null;
}

export function formatBytes(bytes?: number): string {
  if (bytes === undefined || bytes === null || Number.isNaN(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** idx;
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}

export function formatUnixTimestamp(epochSeconds?: number): string {
  if (!epochSeconds) return '—';
  const date = new Date(epochSeconds * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function getVtGuiUrl(
  indicatorType: IndicatorType,
  id: string,
  query: string,
): string {
  switch (indicatorType) {
    case 'file':
      return `https://www.virustotal.com/gui/file/${encodeURIComponent(id)}`;
    case 'url':
      return `https://www.virustotal.com/gui/url/${encodeURIComponent(id)}`;
    case 'domain':
      return `https://www.virustotal.com/gui/domain/${encodeURIComponent(query)}`;
    case 'ip_address':
      return `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(query)}`;
  }
}

export function indicatorTypeTitle(indicatorType: IndicatorType): string {
  switch (indicatorType) {
    case 'file':
      return 'File Artifact';
    case 'url':
      return 'URL';
    case 'domain':
      return 'Domain';
    case 'ip_address':
      return 'IP Address';
  }
}
