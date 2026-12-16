import {useRef, useState, type DragEvent, type FormEvent} from 'react';
import {FileUp, Hash, Search, UploadCloud, X} from 'lucide-react';
import type {WorkspaceMode} from '../types/virustotal';
import {computeFileSha256, detectIndicatorLabel, formatBytes} from '../utils/hash';

interface ScannerInputProps {
  mode: WorkspaceMode;
  onSelectMode: (mode: WorkspaceMode) => void;
  query: string;
  onQueryChange: (val: string) => void;
  onSubmitSearch: (val: string) => void;
  onSubmitUrl: (url: string) => void;
  onLookupHash: (sha256: string, fileName: string) => void;
  onUploadFile: (file: File) => void;
  isLoading: boolean;
  inputRef: React.RefObject<HTMLInputElement | null>;
}

const MODE_TABS: Array<{id: WorkspaceMode; label: string}> = [
  {id: 'universal', label: 'All Indicators'},
  {id: 'file', label: 'File Upload'},
  {id: 'url', label: 'URL'},
  {id: 'network', label: 'Domain & IP'},
];

const PLACEHOLDERS: Record<WorkspaceMode, string> = {
  universal: 'Enter SHA-256 / MD5 hash, https:// URL, domain, or public IPv4/IPv6…',
  file: 'Paste a file hash (MD5, SHA-1, SHA-256) or drop a file below…',
  url: 'https://example.com/path',
  network: 'example.com or 1.1.1.1',
};

export function ScannerInput({
  mode,
  onSelectMode,
  query,
  onQueryChange,
  onSubmitSearch,
  onSubmitUrl,
  onLookupHash,
  onUploadFile,
  isLoading,
  inputRef,
}: ScannerInputProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [localSha256, setLocalSha256] = useState<string | null>(null);
  const [hashingFile, setHashingFile] = useState(false);

  const detectedKind = detectIndicatorLabel(query);

  async function handlePickedFile(file: File) {
    setSelectedFile(file);
    setLocalSha256(null);
    setHashingFile(true);
    try {
      const digest = await computeFileSha256(file);
      setLocalSha256(digest);
    } finally {
      setHashingFile(false);
    }
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void handlePickedFile(file);
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed || isLoading) return;
    if (mode === 'url') {
      onSubmitUrl(trimmed);
    } else {
      onSubmitSearch(trimmed);
    }
  }

  return (
    <section className="ios-glass rounded-[22px] p-5">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4">
        <div
          role="tablist"
          aria-label="Scanner mode"
          className="ios-segmented inline-flex items-center gap-1 rounded-xl p-1"
        >
          {MODE_TABS.map((tab) => {
            const active = mode === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onSelectMode(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-all whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                  active
                    ? 'bg-white text-slate-900 shadow-[0_2px_8px_rgba(15,23,42,0.08)] dark:bg-white/16 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        {query.trim().length > 0 && (
          <span className="text-xs text-slate-600 dark:text-slate-300">
            {detectedKind ? `Detected format: ${detectedKind}` : 'Enter a valid hash, URL, domain, or IP'}
          </span>
        )}
      </div>

      {mode !== 'file' ? (
        <form onSubmit={handleFormSubmit} className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <Search
              className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              placeholder={PLACEHOLDERS[mode]}
              aria-label="Indicator input"
              className="w-full rounded-xl border border-slate-900/10 bg-white/75 py-2.5 pl-10 pr-9 font-mono text-sm text-slate-900 shadow-[inset_0_1px_2px_rgba(15,23,42,0.05)] placeholder:font-sans placeholder:text-slate-400 focus:border-blue-600 focus:bg-white/95 focus:outline-none focus:ring-2 focus:ring-blue-600/20 dark:border-white/12 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-blue-500 dark:focus:bg-slate-950/85"
            />
            {query && (
              <button
                type="button"
                onClick={() => onQueryChange('')}
                aria-label="Clear input"
                className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded-lg p-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={isLoading || !query.trim()}
            className="rounded-xl bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-[0_6px_18px_rgba(37,99,235,0.28),inset_0_1px_0_rgba(255,255,255,0.28)] transition-all hover:bg-blue-500 active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 whitespace-nowrap shrink-0 dark:focus-visible:ring-offset-slate-900"
          >
            {isLoading ? 'Analyzing…' : mode === 'url' ? 'Scan URL' : 'Inspect'}
          </button>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center rounded-2xl border border-dashed px-6 py-8 text-center transition-colors ${
              dragActive
                ? 'border-blue-600 bg-blue-500/10 dark:border-blue-400 dark:bg-blue-500/15'
                : 'border-slate-900/15 bg-white/45 dark:border-white/15 dark:bg-slate-950/35'
            }`}
          >
            <UploadCloud className="h-8 w-8 text-slate-500 dark:text-slate-400" aria-hidden="true" />
            <p className="mt-3 text-sm font-medium text-slate-900 dark:text-slate-100">
              Drop a file to compute its SHA-256 locally or upload to VirusTotal
            </p>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Direct upload supports files up to 32 MB. Uploaded files are shared with VirusTotal.
            </p>
            <input
              ref={fileInputRef}
              type="file"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handlePickedFile(file);
              }}
              className="sr-only"
              aria-label="Choose file for VirusTotal analysis"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="mt-4 inline-flex items-center gap-2 rounded-xl border border-white/80 bg-white/85 px-4 py-2 text-xs font-semibold text-slate-800 shadow-xs transition-all hover:bg-white active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 whitespace-nowrap shrink-0 dark:border-white/12 dark:bg-white/10 dark:text-slate-100 dark:hover:bg-white/18"
            >
              <FileUp className="h-4 w-4" aria-hidden="true" />
              <span>Select File</span>
            </button>
          </div>

          {selectedFile && (
            <div className="flex flex-col justify-between gap-4 border-t border-slate-900/8 pt-4 sm:flex-row sm:items-center dark:border-white/10">
              <div className="min-w-0">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                  {selectedFile.name}
                </p>
                <p className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  <span className="font-mono">{formatBytes(selectedFile.size)}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono truncate max-w-md">
                    {hashingFile
                      ? 'Computing SHA-256…'
                      : localSha256
                        ? `SHA-256: ${localSha256}`
                        : 'Hash unavailable'}
                  </span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {localSha256 && (
                  <button
                    type="button"
                    disabled={isLoading}
                    onClick={() => onLookupHash(localSha256, selectedFile.name)}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-white/80 bg-white/80 px-3.5 py-2 text-xs font-semibold text-slate-800 shadow-xs transition-all hover:bg-white disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 whitespace-nowrap shrink-0 dark:border-white/12 dark:bg-white/10 dark:text-slate-100 dark:hover:bg-white/18"
                  >
                    <Hash className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Lookup Hash Only</span>
                  </button>
                )}
                <button
                  type="button"
                  disabled={isLoading || selectedFile.size > 32 * 1024 * 1024}
                  onClick={() => onUploadFile(selectedFile)}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-[0_6px_18px_rgba(37,99,235,0.28)] transition-all hover:bg-blue-500 active:scale-[0.98] disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 whitespace-nowrap shrink-0"
                >
                  <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{isLoading ? 'Uploading…' : 'Upload & Scan'}</span>
                </button>
              </div>
            </div>
          )}

          <form onSubmit={handleFormSubmit} className="flex flex-col gap-3 border-t border-slate-900/8 pt-4 sm:flex-row dark:border-white/10">
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => onQueryChange(e.target.value)}
              placeholder={PLACEHOLDERS.file}
              aria-label="File hash input"
              className="flex-1 rounded-xl border border-slate-900/10 bg-white/75 px-3.5 py-2 font-mono text-sm text-slate-900 placeholder:font-sans placeholder:text-slate-400 focus:border-blue-600 focus:bg-white/95 focus:outline-none focus:ring-2 focus:ring-blue-600/20 dark:border-white/12 dark:bg-slate-950/60 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
            <button
              type="submit"
              disabled={isLoading || !query.trim()}
              className="rounded-xl border border-white/80 bg-white/80 px-4 py-2 text-xs font-semibold text-slate-800 shadow-xs transition-all hover:bg-white disabled:opacity-50 whitespace-nowrap shrink-0 dark:border-white/12 dark:bg-white/10 dark:text-slate-100 dark:hover:bg-white/18"
            >
              Lookup Hash
            </button>
          </form>
        </div>
      )}
    </section>
  );
}
