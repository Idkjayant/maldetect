import type {WorkspaceMode} from '../types/virustotal';

interface TopBarProps {
  mode: WorkspaceMode;
  onSelectMode: (mode: WorkspaceMode) => void;
  onNewScan: () => void;
}

const NAV_ITEMS: Array<{id: WorkspaceMode; label: string}> = [
  {id: 'universal', label: 'Universal'},
  {id: 'file', label: 'File Scan'},
  {id: 'url', label: 'URL Scan'},
  {id: 'network', label: 'Domain & IP'},
];

export function TopBar({mode, onSelectMode, onNewScan}: TopBarProps) {
  return (
    <header className="ios-glass-chrome sticky top-0 z-30 flex items-center justify-between gap-8 border-b border-white/75 px-6 py-3.5 shadow-[0_1px_12px_rgba(15,23,42,0.04)] dark:border-white/10">
      {/* Zone 1: Single text element wordmark */}
      <a
        href="#top"
        onClick={(e) => {
          e.preventDefault();
          onSelectMode('universal');
        }}
        className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 dark:text-slate-100"
      >
        MALDETECT
      </a>

      {/* Zone 2: 4 concise single-line text navigation links */}
      <nav aria-label="Primary sections" className="hidden md:flex items-center gap-6">
        {NAV_ITEMS.map((item) => {
          const active = mode === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectMode(item.id)}
              className={`relative py-1 text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 rounded ${
                active
                  ? 'text-slate-900 underline decoration-blue-600 decoration-2 underline-offset-8 dark:text-slate-100 dark:decoration-blue-400'
                  : 'text-slate-600 hover:text-slate-900 hover:underline hover:decoration-slate-300 hover:underline-offset-8 dark:text-slate-300 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </nav>

      {/* Zone 3: 1 primary action */}
      <div className="flex items-center shrink-0">
        <button
          type="button"
          onClick={onNewScan}
          className="rounded-xl bg-blue-600 px-4 py-2 text-xs font-semibold text-white shadow-[0_4px_14px_rgba(37,99,235,0.28),inset_0_1px_0_rgba(255,255,255,0.28)] transition-all hover:bg-blue-500 active:scale-[0.98] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-2 whitespace-nowrap shrink-0 dark:focus-visible:ring-offset-slate-950"
        >
          New Scan
        </button>
      </div>
    </header>
  );
}
