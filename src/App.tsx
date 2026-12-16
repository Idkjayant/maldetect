import {useCallback, useEffect, useRef, useState} from 'react';
import {AlertCircle, ArrowUpRight, KeyRound, Moon, RefreshCw, Shield, Sun} from 'lucide-react';
import {ReportView} from './components/ReportView';
import {ScannerInput} from './components/ScannerInput';
import {Sidebar} from './components/Sidebar';
import {TopBar} from './components/TopBar';
import type {
  ApiLookupResponse,
  HistoryItem,
  IndicatorType,
  VtAnalysisObjectResponse,
  VtObjectResponse,
  WorkspaceMode,
} from './types/virustotal';

const HISTORY_STORAGE_KEY = 'sentinelvt_history_v1';
const THEME_STORAGE_KEY = 'sentinelvt_theme_v1';

const SAMPLE_INDICATORS: Array<{label: string; value: string; note: string}> = [
  {label: 'EICAR Test Hash', value: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', note: 'Standard AV test signature (SHA-256)'},
  {label: 'virustotal.com', value: 'https://www.virustotal.com', note: 'URL inspection'},
  {label: 'google.com', value: 'google.com', note: 'Domain DNS & SSL intel'},
  {label: '1.1.1.1', value: '1.1.1.1', note: 'Public resolver IP intel'},
];

function loadInitialHistory(): HistoryItem[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 20) : [];
  } catch {
    return [];
  }
}

export default function App() {
  const [mode, setMode] = useState<WorkspaceMode>('universal');
  const [query, setQuery] = useState('');
  const [apiConfigured, setApiConfigured] = useState<boolean | null>(null);
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  const [history, setHistory] = useState<HistoryItem[]>(loadInitialHistory);
  const [isLoading, setIsLoading] = useState(false);
  const [pendingStatus, setPendingStatus] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [activeReport, setActiveReport] = useState<{
    indicatorType: IndicatorType;
    query: string;
    report: VtObjectResponse;
  } | null>(null);

  const inputRef = useRef<HTMLInputElement | null>(null);
  const activeTaskIdRef = useRef(0);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage failure
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch {
      // Ignore storage failure
    }
  }, [history]);

  const checkApiStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/vt/status');
      if (res.ok) {
        const data = (await res.json()) as {configured?: boolean};
        setApiConfigured(Boolean(data.configured));
      } else {
        setApiConfigured(false);
      }
    } catch {
      setApiConfigured(false);
    }
  }, []);

  useEffect(() => {
    void checkApiStatus();
  }, [checkApiStatus]);

  const recordHistory = useCallback(
    (
      indicatorType: IndicatorType,
      indicatorQuery: string,
      report: VtObjectResponse,
      urlId?: string,
      fileName?: string,
    ) => {
      const stats = report.data.attributes.last_analysis_stats;
      const malicious = stats?.malicious ?? 0;
      const totalEngines =
        (stats?.malicious ?? 0) +
        (stats?.suspicious ?? 0) +
        (stats?.harmless ?? 0) +
        (stats?.undetected ?? 0);

      const label =
        fileName ||
        report.data.attributes.meaningful_name ||
        report.data.attributes.url ||
        indicatorQuery;

      const entry: HistoryItem = {
        id: `${indicatorType}:${indicatorQuery}`,
        indicatorType,
        query: indicatorQuery,
        label,
        malicious,
        totalEngines,
        timestamp: Date.now(),
        urlId,
      };

      setHistory((prev) => [entry, ...prev.filter((item) => item.id !== entry.id)].slice(0, 20));
    },
    [],
  );

  const pollUntilComplete = useCallback(
    async (
      taskId: number,
      analysisId: string,
      indicatorType: IndicatorType,
      indicatorQuery: string,
      urlId?: string,
      fileName?: string,
    ) => {
      const maxAttempts = 20;
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        if (activeTaskIdRef.current !== taskId) return;

        setPendingStatus(
          attempt === 0
            ? 'Submitted to VirusTotal. Waiting for multi-engine analysis…'
            : `VirusTotal analysis in progress (check ${attempt + 1}/${maxAttempts})…`,
        );

        await new Promise((resolve) => setTimeout(resolve, 2500));
        if (activeTaskIdRef.current !== taskId) return;

        const pollRes = await fetch(`/api/vt/analyses/${encodeURIComponent(analysisId)}`);
        if (!pollRes.ok) {
          const errBody = (await pollRes.json().catch(() => null)) as {message?: string} | null;
          throw new Error(errBody?.message || 'Failed to poll VirusTotal analysis.');
        }

        const pollData = (await pollRes.json()) as {analysis: VtAnalysisObjectResponse};
        const status = pollData.analysis.data.attributes.status;

        if (status === 'completed') {
          const fetchPath =
            indicatorType === 'url' && urlId
              ? `/api/vt/urls/${encodeURIComponent(urlId)}`
              : `/api/vt/files/${encodeURIComponent(indicatorQuery)}`;

          const reportRes = await fetch(fetchPath);
          if (reportRes.ok) {
            const reportData = (await reportRes.json()) as ApiLookupResponse;
            if (reportData.report) {
              setActiveReport({
                indicatorType,
                query: indicatorQuery,
                report: reportData.report,
              });
              recordHistory(indicatorType, indicatorQuery, reportData.report, urlId, fileName);
              return;
            }
          }

          // Fallback: construct report object from completed analysis attributes
          const syntheticReport: VtObjectResponse = {
            data: {
              id: urlId || indicatorQuery,
              type: indicatorType,
              attributes: {
                last_analysis_date: pollData.analysis.data.attributes.date,
                last_analysis_stats: pollData.analysis.data.attributes.stats,
                last_analysis_results: pollData.analysis.data.attributes.results,
                url: indicatorType === 'url' ? indicatorQuery : undefined,
                sha256: indicatorType === 'file' ? indicatorQuery : undefined,
                meaningful_name: fileName,
              },
            },
          };
          setActiveReport({
            indicatorType,
            query: indicatorQuery,
            report: syntheticReport,
          });
          recordHistory(indicatorType, indicatorQuery, syntheticReport, urlId, fileName);
          return;
        }
      }

      throw new Error(
        'Analysis is still queued in VirusTotal. Try looking up the same indicator again in a few moments.',
      );
    },
    [recordHistory],
  );

  const pollReportUntilAvailable = useCallback(
    async (
      taskId: number,
      indicatorType: IndicatorType,
      indicatorQuery: string,
      urlId?: string,
      fileName?: string,
    ) => {
      const maxAttempts = 20;
      const fetchPath =
        indicatorType === 'url' && urlId
          ? `/api/vt/urls/${encodeURIComponent(urlId)}`
          : `/api/vt/files/${encodeURIComponent(indicatorQuery)}`;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        if (activeTaskIdRef.current !== taskId) return;

        setPendingStatus(
          attempt === 0
            ? 'Already queued in VirusTotal. Waiting for scan report…'
            : `Waiting for VirusTotal report (check ${attempt + 1}/${maxAttempts})…`,
        );

        await new Promise((resolve) => setTimeout(resolve, 2500));
        if (activeTaskIdRef.current !== taskId) return;

        const res = await fetch(fetchPath);
        if (res.ok) {
          const data = (await res.json()) as ApiLookupResponse;
          if (data.report) {
            setActiveReport({
              indicatorType,
              query: indicatorQuery,
              report: data.report,
            });
            recordHistory(indicatorType, indicatorQuery, data.report, urlId, fileName);
            return;
          }
        } else if (res.status !== 404) {
          const errBody = (await res.json().catch(() => null)) as {message?: string} | null;
          throw new Error(errBody?.message || 'Failed to retrieve VirusTotal report.');
        }
      }

      throw new Error(
        'Analysis is still queued in VirusTotal. Try inspecting the same indicator again in a few moments.',
      );
    },
    [recordHistory],
  );

  const handleApiPayload = useCallback(
    async (taskId: number, res: Response, fileName?: string) => {
      const payload = (await res.json().catch(() => null)) as
        | (ApiLookupResponse & {error?: string; message?: string})
        | null;

      if (!res.ok) {
        if (payload?.error === 'VIRUSTOTAL_API_KEY_MISSING') {
          setApiConfigured(false);
        }
        throw new Error(payload?.message || 'Request to VirusTotal backend failed.');
      }

      if (!payload) {
        throw new Error('Empty response received from server.');
      }

      setApiConfigured(true);

      if (payload.report) {
        setActiveReport({
          indicatorType: payload.indicatorType,
          query: payload.query,
          report: payload.report,
        });
        recordHistory(
          payload.indicatorType,
          payload.query,
          payload.report,
          payload.urlId,
          fileName || payload.fileName,
        );
        return;
      }

      if (payload.pending && payload.analysis?.data?.id) {
        await pollUntilComplete(
          taskId,
          payload.analysis.data.id,
          payload.indicatorType,
          payload.query,
          payload.urlId,
          fileName || payload.fileName,
        );
        return;
      }

      if (payload.pending && payload.pendingLookup) {
        await pollReportUntilAvailable(
          taskId,
          payload.indicatorType,
          payload.query,
          payload.urlId,
          fileName || payload.fileName,
        );
        return;
      }

      throw new Error('VirusTotal did not return a report or analysis ID.');
    },
    [pollReportUntilAvailable, pollUntilComplete, recordHistory],
  );

  const runSearch = useCallback(
    async (rawQuery: string) => {
      const trimmed = rawQuery.trim();
      if (!trimmed) return;

      const taskId = ++activeTaskIdRef.current;
      setIsLoading(true);
      setPendingStatus(null);
      setErrorMessage(null);
      setQuery(trimmed);

      try {
        const res = await fetch(`/api/vt/search?q=${encodeURIComponent(trimmed)}`);
        if (activeTaskIdRef.current !== taskId) return;
        await handleApiPayload(taskId, res);
      } catch (err) {
        if (activeTaskIdRef.current === taskId) {
          setErrorMessage(err instanceof Error ? err.message : 'Lookup failed.');
        }
      } finally {
        if (activeTaskIdRef.current === taskId) {
          setIsLoading(false);
          setPendingStatus(null);
        }
      }
    },
    [handleApiPayload],
  );

  const runUrlScan = useCallback(
    async (targetUrl: string) => {
      const trimmed = targetUrl.trim();
      if (!trimmed) return;
      const normalizedUrl = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

      const taskId = ++activeTaskIdRef.current;
      setIsLoading(true);
      setPendingStatus(null);
      setErrorMessage(null);
      setQuery(normalizedUrl);

      try {
        const res = await fetch('/api/vt/urls/scan', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({url: normalizedUrl}),
        });
        if (activeTaskIdRef.current !== taskId) return;
        await handleApiPayload(taskId, res);
      } catch (err) {
        if (activeTaskIdRef.current === taskId) {
          setErrorMessage(err instanceof Error ? err.message : 'URL scan failed.');
        }
      } finally {
        if (activeTaskIdRef.current === taskId) {
          setIsLoading(false);
          setPendingStatus(null);
        }
      }
    },
    [handleApiPayload],
  );

  const runHashLookup = useCallback(
    async (sha256: string, fileName: string) => {
      const taskId = ++activeTaskIdRef.current;
      setIsLoading(true);
      setPendingStatus(null);
      setErrorMessage(null);
      setQuery(sha256);

      try {
        const res = await fetch(`/api/vt/files/${encodeURIComponent(sha256)}`);
        if (activeTaskIdRef.current !== taskId) return;
        await handleApiPayload(taskId, res, fileName);
      } catch (err) {
        if (activeTaskIdRef.current === taskId) {
          setErrorMessage(err instanceof Error ? err.message : 'Hash lookup failed.');
        }
      } finally {
        if (activeTaskIdRef.current === taskId) {
          setIsLoading(false);
          setPendingStatus(null);
        }
      }
    },
    [handleApiPayload],
  );

  const runFileUpload = useCallback(
    async (file: File) => {
      const taskId = ++activeTaskIdRef.current;
      setIsLoading(true);
      setPendingStatus('Uploading artifact to VirusTotal…');
      setErrorMessage(null);

      try {
        const formData = new FormData();
        formData.append('file', file);
        const res = await fetch('/api/vt/files/scan', {
          method: 'POST',
          body: formData,
        });
        if (activeTaskIdRef.current !== taskId) return;
        await handleApiPayload(taskId, res, file.name);
      } catch (err) {
        if (activeTaskIdRef.current === taskId) {
          setErrorMessage(err instanceof Error ? err.message : 'File upload failed.');
        }
      } finally {
        if (activeTaskIdRef.current === taskId) {
          setIsLoading(false);
          setPendingStatus(null);
        }
      }
    },
    [handleApiPayload],
  );

  function handleSelectHistory(item: HistoryItem) {
    setMode(
      item.indicatorType === 'file'
        ? 'file'
        : item.indicatorType === 'url'
          ? 'url'
          : 'network',
    );
    void runSearch(item.query);
  }

  function handleNewScan() {
    activeTaskIdRef.current += 1;
    setIsLoading(false);
    setPendingStatus(null);
    setErrorMessage(null);
    setActiveReport(null);
    setQuery('');
    setTimeout(() => inputRef.current?.focus(), 20);
  }

  return (
    <div id="top" className="ios-canvas flex min-h-screen flex-col text-slate-900 dark:text-slate-100">
      <TopBar mode={mode} onSelectMode={setMode} onNewScan={handleNewScan} />

      <div className="flex flex-1">
        <Sidebar
          mode={mode}
          onSelectMode={setMode}
          history={history}
          activeQuery={activeReport?.query ?? null}
          onSelectHistory={handleSelectHistory}
          onClearHistory={() => setHistory([])}
          apiConfigured={apiConfigured}
          darkMode={darkMode}
          onToggleDarkMode={() => setDarkMode((d) => !d)}
        />

        <main className="min-w-0 flex-1 px-4 py-6 sm:px-8 lg:px-10">
          <div className="mx-auto flex max-w-[1120px] flex-col gap-6">
            {/* Contextual Workspace Header */}
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 text-balance dark:text-slate-100 sm:text-3xl">
                  Threat &amp; Artifact Analysis
                </h1>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  Query multi-engine file verdicts, URL reputation, DNS records, and IP intelligence directly from VirusTotal.
                </p>
              </div>

              <div className="flex items-center gap-3 lg:hidden">
                <button
                  type="button"
                  onClick={() => setDarkMode((d) => !d)}
                  aria-label="Toggle color theme"
                  className="ios-glass inline-flex items-center gap-1.5 rounded-xl px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200"
                >
                  {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
                  <span>{darkMode ? 'Light' : 'Dark'}</span>
                </button>
              </div>
            </div>

            {/* Missing API Key Banner */}
            {apiConfigured === false && (
              <div
                role="status"
                className="flex flex-col justify-between gap-4 rounded-[22px] border border-amber-400/50 bg-amber-50/70 p-4 backdrop-blur-2xl sm:flex-row sm:items-center dark:border-amber-500/30 dark:bg-amber-950/40"
              >
                <div className="flex items-start gap-3">
                  <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-amber-700 dark:text-amber-400" aria-hidden="true" />
                  <div>
                    <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      VirusTotal API key not configured
                    </p>
                    <p className="mt-0.5 text-xs text-slate-700 dark:text-slate-300">
                      Add <code className="font-mono font-semibold">VIRUSTOTAL_API_KEY</code> in AI Studio{' '}
                      <span className="font-medium">Settings → Secrets</span> so the server can authenticate requests to{' '}
                      <span className="font-mono">virustotal.com/api/v3</span>.
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <a
                    href="https://www.virustotal.com/gui/my-apikey"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 rounded-xl border border-white/80 bg-white/80 px-3 py-1.5 text-xs font-medium text-slate-900 hover:bg-white whitespace-nowrap dark:border-white/15 dark:bg-white/10 dark:text-slate-100"
                  >
                    <span>Get API Key</span>
                    <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </a>
                  <button
                    type="button"
                    onClick={() => void checkApiStatus()}
                    className="inline-flex items-center gap-1 rounded-xl bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 whitespace-nowrap dark:bg-slate-100 dark:text-slate-900"
                  >
                    <RefreshCw className="h-3 w-3" aria-hidden="true" />
                    <span>Recheck</span>
                  </button>
                </div>
              </div>
            )}

            {/* Scanner Controls */}
            <ScannerInput
              mode={mode}
              onSelectMode={setMode}
              query={query}
              onQueryChange={setQuery}
              onSubmitSearch={(val) => void runSearch(val)}
              onSubmitUrl={(val) => void runUrlScan(val)}
              onLookupHash={(sha256, name) => void runHashLookup(sha256, name)}
              onUploadFile={(file) => void runFileUpload(file)}
              isLoading={isLoading}
              inputRef={inputRef}
            />

            {/* Error State */}
            {errorMessage && (
              <div
                role="alert"
                className="flex items-start justify-between gap-4 rounded-[22px] border border-red-400/45 bg-red-50/75 p-4 backdrop-blur-2xl dark:border-red-500/30 dark:bg-red-950/40"
              >
                <div className="flex items-start gap-3">
                  <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-600 dark:text-red-400" aria-hidden="true" />
                  <div>
                    <p className="text-sm font-semibold text-red-900 dark:text-red-200">
                      Analysis request could not be completed
                    </p>
                    <p className="mt-0.5 text-xs text-red-800 dark:text-red-300">
                      {errorMessage}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setErrorMessage(null)}
                  className="rounded-lg px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-500/10 dark:text-red-300 shrink-0"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Loading / Polling Skeleton */}
            {isLoading && (
              <section
                aria-busy="true"
                className="ios-glass rounded-[22px] p-6"
              >
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  {pendingStatus || 'Querying VirusTotal v3 API…'}
                </p>
                <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-4">
                  {[0, 1, 2, 3].map((slot) => (
                    <div
                      key={slot}
                      className="h-20 animate-pulse rounded-xl bg-slate-900/6 dark:bg-white/8"
                    />
                  ))}
                </div>
                <div className="mt-6 flex flex-col gap-2.5">
                  {[0, 1, 2, 3, 4].map((row) => (
                    <div
                      key={row}
                      className="h-9 animate-pulse rounded-lg bg-slate-900/6 dark:bg-white/8"
                    />
                  ))}
                </div>
              </section>
            )}

            {/* Active Report */}
            {!isLoading && activeReport && (
              <ReportView
                indicatorType={activeReport.indicatorType}
                query={activeReport.query}
                report={activeReport.report}
              />
            )}

            {/* Empty / Ready State */}
            {!isLoading && !activeReport && (
              <section className="ios-glass rounded-[22px] p-6">
                <div className="flex flex-col gap-6 md:flex-row md:items-start md:justify-between">
                  <div className="max-w-lg">
                    <div className="inline-flex items-center gap-2 text-xs font-medium text-slate-600 dark:text-slate-400">
                      <Shield className="h-4 w-4 text-blue-600 dark:text-blue-400" aria-hidden="true" />
                      <span>Ready for live lookup</span>
                    </div>
                    <h2 className="mt-2 font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                      Inspect any file, URL, domain, or IP address
                    </h2>
                    <p className="mt-1.5 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                      All requests are proxied server-side to <span className="font-mono text-xs">https://www.virustotal.com/api/v3</span>.
                      Paste an indicator above, drop a file to hash locally before uploading, or run one of these public verification queries:
                    </p>
                  </div>

                  <div className="grid w-full max-w-md grid-cols-1 gap-2.5 sm:grid-cols-2">
                    {SAMPLE_INDICATORS.map((sample) => (
                      <button
                        key={sample.label}
                        type="button"
                        onClick={() => {
                          setMode('universal');
                          void runSearch(sample.value);
                        }}
                        className="flex flex-col rounded-2xl border border-white/80 bg-white/55 p-3.5 text-left shadow-xs transition-all hover:bg-white/85 active:scale-[0.985] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 dark:border-white/12 dark:bg-white/6 dark:hover:bg-white/12"
                      >
                        <span className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {sample.label}
                        </span>
                        <span className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">
                          {sample.note}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </section>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
