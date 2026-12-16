import {useMemo, useState} from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  IndicatorType,
  VtEngineResult,
  VtObjectResponse,
} from '../types/virustotal';
import {
  formatBytes,
  formatUnixTimestamp,
  getVtGuiUrl,
  indicatorTypeTitle,
} from '../utils/hash';

interface ReportViewProps {
  indicatorType: IndicatorType;
  query: string;
  report: VtObjectResponse;
}

type DetailTab = 'engines' | 'properties' | 'json';
type EngineFilter = 'all' | 'flagged' | 'clean';

export function ReportView({indicatorType, query, report}: ReportViewProps) {
  const [activeTab, setActiveTab] = useState<DetailTab>('engines');
  const [engineFilter, setEngineFilter] = useState<EngineFilter>('all');
  const [engineSearch, setEngineSearch] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const attrs = report.data.attributes;
  const stats = attrs.last_analysis_stats ?? {
    malicious: 0,
    suspicious: 0,
    undetected: 0,
    harmless: 0,
    timeout: 0,
  };

  const malicious = stats.malicious || 0;
  const suspicious = stats.suspicious || 0;
  const harmless = stats.harmless || 0;
  const undetected = stats.undetected || 0;
  const timeout = (stats.timeout || 0) + (stats['confirmed-timeout'] || 0);
  const totalEvaluated = malicious + suspicious + harmless + undetected;
  const totalAll = Math.max(totalEvaluated + timeout, 1);

  const verdict = useMemo(() => {
    if (malicious > 0) {
      return {
        label: 'Malicious',
        tone: 'text-red-700 dark:text-red-400',
        Icon: ShieldAlert,
      };
    }
    if (suspicious > 0) {
      return {
        label: 'Suspicious',
        tone: 'text-amber-700 dark:text-amber-400',
        Icon: AlertTriangle,
      };
    }
    return {
      label: 'Clean',
      tone: 'text-emerald-700 dark:text-emerald-400',
      Icon: ShieldCheck,
    };
  }, [malicious, suspicious]);

  const engines = useMemo(() => {
    const raw = attrs.last_analysis_results ?? {};
    const list: VtEngineResult[] = Object.values(raw);
    const rank = (cat: VtEngineResult['category']) => {
      if (cat === 'malicious') return 0;
      if (cat === 'suspicious') return 1;
      if (cat === 'harmless' || cat === 'undetected') return 2;
      return 3;
    };
    return list.sort((a, b) => {
      const diff = rank(a.category) - rank(b.category);
      if (diff !== 0) return diff;
      return a.engine_name.localeCompare(b.engine_name);
    });
  }, [attrs.last_analysis_results]);

  const filteredEngines = useMemo(() => {
    const q = engineSearch.trim().toLowerCase();
    return engines.filter((engine) => {
      if (engineFilter === 'flagged') {
        if (engine.category !== 'malicious' && engine.category !== 'suspicious') {
          return false;
        }
      } else if (engineFilter === 'clean') {
        if (engine.category !== 'harmless' && engine.category !== 'undetected') {
          return false;
        }
      }
      if (!q) return true;
      return (
        engine.engine_name.toLowerCase().includes(q) ||
        (engine.result ?? '').toLowerCase().includes(q)
      );
    });
  }, [engines, engineFilter, engineSearch]);

  const primaryIdentifier =
    attrs.sha256 || attrs.url || (indicatorType === 'domain' || indicatorType === 'ip_address' ? report.data.id : query);

  const vtGuiUrl = getVtGuiUrl(indicatorType, report.data.id, query);

  async function handleCopy(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(label);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard unavailable
    }
  }

  const VerdictIcon = verdict.Icon;
  const communityHarmless = attrs.total_votes?.harmless ?? 0;
  const communityMalicious = attrs.total_votes?.malicious ?? 0;

  return (
    <div className="flex flex-col gap-6">
      {/* Summary Strip */}
      <section className="ios-glass rounded-[22px] overflow-hidden">
        <div className="grid grid-cols-1 divide-y divide-slate-900/8 md:grid-cols-4 md:divide-x md:divide-y-0 dark:divide-white/10">
          <div className="p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Vendor Verdict
            </p>
            <div className="mt-2 flex items-baseline gap-2.5">
              <span className={`font-mono text-3xl font-semibold ${verdict.tone}`}>
                {malicious}
                <span className="text-lg text-slate-400 dark:text-slate-500">
                  /{totalEvaluated || engines.length}
                </span>
              </span>
            </div>
            <p className={`mt-1.5 inline-flex items-center gap-1.5 text-xs font-semibold ${verdict.tone}`}>
              <VerdictIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{verdict.label}</span>
              {suspicious > 0 && (
                <span className="text-slate-500 dark:text-slate-400 font-normal">
                  · {suspicious} suspicious
                </span>
              )}
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              {indicatorTypeTitle(indicatorType)}
            </p>
            <div className="mt-2 flex items-center gap-2">
              <p className="font-mono text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                {attrs.meaningful_name || primaryIdentifier}
              </p>
              <button
                type="button"
                onClick={() => void handleCopy('primary', primaryIdentifier)}
                aria-label="Copy primary identifier"
                className="rounded-lg p-1 text-slate-400 hover:bg-white/70 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200 shrink-0"
              >
                {copiedKey === 'primary' ? (
                  <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                ) : (
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                )}
              </button>
            </div>
            <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 truncate">
              {indicatorType === 'file' && (
                <>
                  {formatBytes(attrs.size)}
                  {attrs.type_description ? ` · ${attrs.type_description}` : ''}
                </>
              )}
              {indicatorType === 'url' &&
                (attrs.last_http_response_code
                  ? `HTTP ${attrs.last_http_response_code}${attrs.title ? ` · ${attrs.title}` : ''}`
                  : attrs.last_final_url || 'URL report')}
              {indicatorType === 'domain' &&
                (attrs.registrar ? `Registrar: ${attrs.registrar}` : 'Domain intelligence')}
              {indicatorType === 'ip_address' &&
                (attrs.as_owner
                  ? `AS${attrs.asn ?? ''} · ${attrs.as_owner}`
                  : 'IP address intelligence')}
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Community Reputation
            </p>
            <p className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100">
              {attrs.reputation ?? 0}
            </p>
            <p className="mt-1.5 flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-mono">{communityHarmless} harmless</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{communityMalicious} malicious</span>
            </p>
          </div>

          <div className="p-5">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Last Analysis
            </p>
            <p className="mt-2 font-mono text-sm font-medium text-slate-900 dark:text-slate-100">
              {formatUnixTimestamp(attrs.last_analysis_date)}
            </p>
            <a
              href={vtGuiUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="mt-2 inline-flex items-center gap-1 text-xs font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              <span>Open on VirusTotal</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
          </div>
        </div>

        {/* Breakdown Bar */}
        <div className="border-t border-slate-900/8 px-5 py-3.5 dark:border-white/10">
          <div className="flex h-2 w-full overflow-hidden rounded-full bg-slate-900/8 dark:bg-white/10">
            {malicious > 0 && (
              <div
                style={{width: `${(malicious / totalAll) * 100}%`}}
                className="bg-red-600"
                title={`Malicious: ${malicious}`}
              />
            )}
            {suspicious > 0 && (
              <div
                style={{width: `${(suspicious / totalAll) * 100}%`}}
                className="bg-amber-500"
                title={`Suspicious: ${suspicious}`}
              />
            )}
            {harmless + undetected > 0 && (
              <div
                style={{width: `${((harmless + undetected) / totalAll) * 100}%`}}
                className="bg-emerald-600"
                title={`Clean / Undetected: ${harmless + undetected}`}
              />
            )}
          </div>
          <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
            <span className="font-mono">Malicious: {malicious}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">Suspicious: {suspicious}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">Undetected: {undetected}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">Harmless: {harmless}</span>
            {timeout > 0 && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono">Timeout: {timeout}</span>
              </>
            )}
          </div>
        </div>
      </section>

      {/* Detail Tabs & Content */}
      <section className="ios-glass rounded-[22px] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-900/8 px-5 py-3 dark:border-white/10">
          <div
            role="tablist"
            aria-label="Report sections"
            className="ios-segmented inline-flex items-center gap-1 rounded-xl p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'engines'}
              onClick={() => setActiveTab('engines')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-all whitespace-nowrap shrink-0 ${
                activeTab === 'engines'
                  ? 'bg-white text-slate-900 shadow-[0_2px_8px_rgba(15,23,42,0.08)] dark:bg-white/16 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100'
              }`}
            >
              Security Vendors ({engines.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'properties'}
              onClick={() => setActiveTab('properties')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-all whitespace-nowrap shrink-0 ${
                activeTab === 'properties'
                  ? 'bg-white text-slate-900 shadow-[0_2px_8px_rgba(15,23,42,0.08)] dark:bg-white/16 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100'
              }`}
            >
              Properties &amp; Intel
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'json'}
              onClick={() => setActiveTab('json')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-all whitespace-nowrap shrink-0 ${
                activeTab === 'json'
                  ? 'bg-white text-slate-900 shadow-[0_2px_8px_rgba(15,23,42,0.08)] dark:bg-white/16 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100'
              }`}
            >
              Raw JSON
            </button>
          </div>

          {activeTab === 'engines' && (
            <div className="flex flex-wrap items-center gap-3">
              <div className="ios-segmented inline-flex items-center gap-1 rounded-xl p-1">
                {(['all', 'flagged', 'clean'] as const).map((filterKey) => (
                  <button
                    key={filterKey}
                    type="button"
                    onClick={() => setEngineFilter(filterKey)}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium capitalize transition-all whitespace-nowrap shrink-0 ${
                      engineFilter === filterKey
                        ? 'bg-white text-slate-900 shadow-[0_2px_8px_rgba(15,23,42,0.08)] dark:bg-white/16 dark:text-slate-100'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100'
                    }`}
                  >
                    {filterKey}
                  </button>
                ))}
              </div>
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={engineSearch}
                  onChange={(e) => setEngineSearch(e.target.value)}
                  placeholder="Filter vendors…"
                  aria-label="Filter security vendors"
                  className="w-44 rounded-xl border border-slate-900/10 bg-white/75 py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:bg-white focus:outline-none dark:border-white/12 dark:bg-slate-950/60 dark:text-slate-100"
                />
              </div>
            </div>
          )}
        </div>

        {activeTab === 'engines' && (
          <div className="overflow-x-auto">
            {filteredEngines.length === 0 ? (
              <div className="px-5 py-10 text-center text-sm text-slate-500 dark:text-slate-400">
                No vendor engines match the current filter.
              </div>
            ) : (
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-900/8 text-xs font-medium text-slate-500 dark:border-white/10 dark:text-slate-400">
                    <th className="px-5 py-2.5">Security Vendor</th>
                    <th className="px-5 py-2.5">Classification</th>
                    <th className="px-5 py-2.5">Engine Result</th>
                    <th className="px-5 py-2.5 text-right">Engine Update</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-900/6 dark:divide-white/8">
                  {filteredEngines.map((engine) => {
                    const isMalicious = engine.category === 'malicious';
                    const isSuspicious = engine.category === 'suspicious';
                    const isClean =
                      engine.category === 'harmless' || engine.category === 'undetected';

                    return (
                      <tr
                        key={engine.engine_name}
                        className="h-10 transition-colors hover:bg-white/45 dark:hover:bg-white/6"
                      >
                        <td className="px-5 py-2 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {engine.engine_name}
                        </td>
                        <td className="px-5 py-2 whitespace-nowrap">
                          {isMalicious ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400">
                              <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>Malicious</span>
                            </span>
                          ) : isSuspicious ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>Suspicious</span>
                            </span>
                          ) : isClean ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span className="capitalize">{engine.category}</span>
                            </span>
                          ) : (
                            <span className="text-xs text-slate-500 capitalize dark:text-slate-400">
                              {engine.category}
                            </span>
                          )}
                        </td>
                        <td className="px-5 py-2 font-mono text-xs text-slate-700 dark:text-slate-300">
                          {engine.result || '—'}
                        </td>
                        <td className="px-5 py-2 text-right font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {engine.engine_update || '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {activeTab === 'properties' && (
          <div className="divide-y divide-slate-900/8 dark:divide-white/10">
            <div className="grid grid-cols-1 gap-x-8 gap-y-4 p-5 md:grid-cols-2">
              {indicatorType === 'file' && (
                <>
                  <PropertyRow label="SHA-256" value={attrs.sha256} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="SHA-1" value={attrs.sha1} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="MD5" value={attrs.md5} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="SSDEEP" value={attrs.ssdeep} mono />
                  <PropertyRow label="File Size" value={formatBytes(attrs.size)} mono />
                  <PropertyRow label="File Type" value={attrs.type_description} />
                  <PropertyRow label="Magic Header" value={attrs.magic} />
                  <PropertyRow label="Times Submitted" value={attrs.times_submitted?.toString()} mono />
                  <PropertyRow label="First Submission" value={formatUnixTimestamp(attrs.first_submission_date)} mono />
                  <PropertyRow label="Tags" value={attrs.tags?.join(' · ')} />
                </>
              )}

              {indicatorType === 'url' && (
                <>
                  <PropertyRow label="Submitted URL" value={attrs.url || query} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="Final URL" value={attrs.last_final_url} mono />
                  <PropertyRow label="Page Title" value={attrs.title} />
                  <PropertyRow label="HTTP Status" value={attrs.last_http_response_code?.toString()} mono />
                  <PropertyRow label="Content Length" value={formatBytes(attrs.last_http_response_content_length)} mono />
                  <PropertyRow label="First Submission" value={formatUnixTimestamp(attrs.first_submission_date)} mono />
                  <PropertyRow
                    label="Categories"
                    value={
                      attrs.categories
                        ? Object.entries(attrs.categories)
                            .map(([k, v]) => `${k}: ${v}`)
                            .join(' · ')
                        : undefined
                    }
                  />
                  <PropertyRow
                    label="Redirection Chain"
                    value={attrs.redirection_chain?.join(' -> ')}
                    mono
                  />
                </>
              )}

              {indicatorType === 'domain' && (
                <>
                  <PropertyRow label="Domain" value={report.data.id} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="Registrar" value={attrs.registrar} />
                  <PropertyRow label="Created" value={formatUnixTimestamp(attrs.creation_date)} mono />
                  <PropertyRow label="Expires" value={formatUnixTimestamp(attrs.expiration_date)} mono />
                  <PropertyRow
                    label="Certificate Issuer"
                    value={attrs.last_https_certificate?.issuer?.O || attrs.last_https_certificate?.issuer?.CN}
                  />
                  <PropertyRow
                    label="Certificate Valid Until"
                    value={attrs.last_https_certificate?.validity?.not_after}
                    mono
                  />
                  <PropertyRow
                    label="Categories"
                    value={
                      attrs.categories
                        ? Object.entries(attrs.categories)
                            .slice(0, 6)
                            .map(([k, v]) => `${k}: ${v}`)
                            .join(' · ')
                        : undefined
                    }
                  />
                  <PropertyRow label="Tags" value={attrs.tags?.join(' · ')} />
                </>
              )}

              {indicatorType === 'ip_address' && (
                <>
                  <PropertyRow label="IP Address" value={report.data.id} mono onCopy={handleCopy} copiedKey={copiedKey} />
                  <PropertyRow label="ASN" value={attrs.asn ? `AS${attrs.asn}` : undefined} mono />
                  <PropertyRow label="AS Owner" value={attrs.as_owner} />
                  <PropertyRow label="Network CIDR" value={attrs.network} mono />
                  <PropertyRow label="Country" value={attrs.country} />
                  <PropertyRow label="Continent" value={attrs.continent} />
                  <PropertyRow label="Registry" value={attrs.regional_internet_registry} />
                  <PropertyRow label="Tags" value={attrs.tags?.join(' · ')} />
                </>
              )}
            </div>

            {indicatorType === 'domain' && attrs.last_dns_records && attrs.last_dns_records.length > 0 && (
              <div className="p-5">
                <h3 className="pb-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  DNS Records
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-900/8 text-slate-500 dark:border-white/10 dark:text-slate-400">
                        <th className="py-2 pr-4 font-medium">Type</th>
                        <th className="py-2 pr-4 font-medium">Value</th>
                        <th className="py-2 text-right font-medium">TTL</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-900/6 dark:divide-white/8">
                      {attrs.last_dns_records.slice(0, 20).map((rec, idx) => (
                        <tr key={`${rec.type}-${rec.value}-${idx}`}>
                          <td className="py-2 pr-4 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                            {rec.type}
                          </td>
                          <td className="py-2 pr-4 font-mono text-slate-700 dark:text-slate-300 break-all">
                            {rec.value}
                          </td>
                          <td className="py-2 text-right font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {rec.ttl ?? '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {attrs.whois && (
              <div className="p-5">
                <h3 className="pb-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
                  WHOIS Record
                </h3>
                <pre className="max-h-72 overflow-auto rounded-xl border border-slate-900/10 bg-white/55 p-4 font-mono text-xs leading-relaxed text-slate-700 dark:border-white/10 dark:bg-slate-950/55 dark:text-slate-300">
                  {attrs.whois}
                </pre>
              </div>
            )}
          </div>
        )}

        {activeTab === 'json' && (
          <div className="p-5">
            <div className="flex items-center justify-between pb-3">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Raw VirusTotal API v3 response object
              </p>
              <button
                type="button"
                onClick={() => void handleCopy('json', JSON.stringify(report, null, 2))}
                className="inline-flex items-center gap-1.5 rounded-xl border border-white/80 bg-white/75 px-2.5 py-1 text-xs font-medium text-slate-700 shadow-xs hover:bg-white dark:border-white/12 dark:bg-white/10 dark:text-slate-200 dark:hover:bg-white/18"
              >
                {copiedKey === 'json' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy JSON</span>
                  </>
                )}
              </button>
            </div>
            <pre className="max-h-[540px] overflow-auto rounded-xl border border-slate-900/10 bg-white/55 p-4 font-mono text-xs leading-relaxed text-slate-800 dark:border-white/10 dark:bg-slate-950/55 dark:text-slate-200">
              {JSON.stringify(report, null, 2)}
            </pre>
          </div>
        )}
      </section>
    </div>
  );
}

interface PropertyRowProps {
  label: string;
  value?: string;
  mono?: boolean;
  onCopy?: (label: string, value: string) => void;
  copiedKey?: string | null;
}

function PropertyRow({label, value, mono, onCopy, copiedKey}: PropertyRowProps) {
  return (
    <div className="flex flex-col gap-1 border-b border-slate-900/6 pb-3 dark:border-white/8">
      <dt className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="flex items-center justify-between gap-2">
        <span
          className={`text-sm text-slate-900 dark:text-slate-100 break-all ${
            mono ? 'font-mono text-xs' : ''
          }`}
        >
          {value || '—'}
        </span>
        {value && onCopy && (
          <button
            type="button"
            onClick={() => onCopy(label, value)}
            aria-label={`Copy ${label}`}
            className="rounded-lg p-1 text-slate-400 hover:bg-white/70 hover:text-slate-700 dark:hover:bg-white/10 dark:hover:text-slate-200 shrink-0"
          >
            {copiedKey === label ? (
              <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        )}
      </dd>
    </div>
  );
}
