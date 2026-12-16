import {FileSearch, Globe, Link2, Moon, Search, Sun, Trash2} from 'lucide-react';
import type {HistoryItem, WorkspaceMode} from '../types/virustotal';

interface SidebarProps {
  mode: WorkspaceMode;
  onSelectMode: (mode: WorkspaceMode) => void;
  history: HistoryItem[];
  activeQuery: string | null;
  onSelectHistory: (item: HistoryItem) => void;
  onClearHistory: () => void;
  apiConfigured: boolean | null;
  darkMode: boolean;
  onToggleDarkMode: () => void;
}

const MODE_LINKS: Array<{
  id: WorkspaceMode;
  label: string;
  description: string;
  Icon: typeof Search;
}> = [
  {id: 'universal', label: 'Universal Search', description: 'Hash, URL, domain, IP', Icon: Search},
  {id: 'file', label: 'File Upload', description: 'SHA-256 or up to 32 MB', Icon: FileSearch},
  {id: 'url', label: 'URL Scanner', description: 'Live webpage verdict', Icon: Link2},
  {id: 'network', label: 'Domain & IP', description: 'DNS, WHOIS, ASN intel', Icon: Globe},
];

export function Sidebar({
  mode,
  onSelectMode,
  history,
  activeQuery,
  onSelectHistory,
  onClearHistory,
  apiConfigured,
  darkMode,
  onToggleDarkMode,
}: SidebarProps) {
  return (
    <aside className="ios-glass-chrome hidden lg:flex w-64 shrink-0 flex-col justify-between border-r border-white/75 dark:border-white/10">
      <div className="flex flex-col gap-6 p-4">
        <div>
          <p className="px-2.5 pb-2 text-xs font-medium text-slate-500 dark:text-slate-400">
            Inspection Modes
          </p>
          <div className="flex flex-col gap-1">
            {MODE_LINKS.map(({id, label, description, Icon}) => {
              const active = mode === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => onSelectMode(id)}
                  className={`flex items-start gap-3 rounded-xl px-2.5 py-2.5 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                    active
                      ? 'bg-white/85 text-slate-900 shadow-[0_2px_10px_rgba(15,23,42,0.06),inset_0_1px_0_rgba(255,255,255,0.9)] dark:bg-white/12 dark:text-slate-100 dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08)]'
                      : 'text-slate-600 hover:bg-white/45 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/6 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-medium leading-tight whitespace-nowrap truncate">
                      {label}
                    </span>
                    <span className="block pt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {description}
                    </span>
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="border-t border-slate-900/8 pt-4 dark:border-white/10">
          <div className="flex items-center justify-between px-2.5 pb-2">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Recent Lookups
            </p>
            {history.length > 0 && (
              <button
                type="button"
                onClick={onClearHistory}
                className="inline-flex items-center gap-1 rounded px-1 text-xs text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                title="Clear recent lookups"
              >
                <Trash2 className="h-3 w-3" aria-hidden="true" />
                <span>Clear</span>
              </button>
            )}
          </div>

          {history.length === 0 ? (
            <p className="px-2.5 py-2 text-xs text-slate-500 dark:text-slate-400">
              Completed lookups appear here for quick re-inspection.
            </p>
          ) : (
            <ul className="flex max-h-72 flex-col gap-1 overflow-y-auto">
              {history.map((item) => {
                const isSelected = activeQuery === item.query;
                const flagged = item.malicious > 0;
                return (
                  <li key={item.id}>
                    <button
                      type="button"
                      onClick={() => onSelectHistory(item)}
                      className={`w-full rounded-xl px-2.5 py-2 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                        isSelected
                          ? 'bg-white/85 text-slate-900 shadow-[0_2px_10px_rgba(15,23,42,0.06)] dark:bg-white/12 dark:text-slate-100'
                          : 'text-slate-700 hover:bg-white/45 dark:text-slate-300 dark:hover:bg-white/6'
                      }`}
                    >
                      <span className="block font-mono text-xs font-medium truncate">
                        {item.label}
                      </span>
                      <span className="mt-0.5 flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                        <span
                          className={
                            flagged
                              ? 'font-mono font-medium text-red-600 dark:text-red-400'
                              : 'font-mono text-emerald-700 dark:text-emerald-400'
                          }
                        >
                          {item.malicious}/{item.totalEngines}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="truncate">
                          {item.indicatorType === 'ip_address' ? 'IP' : item.indicatorType}
                        </span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>

      <div className="border-t border-slate-900/8 p-4 dark:border-white/10">
        <div className="flex items-center justify-between gap-2 pb-3">
          <span className="text-xs font-medium text-slate-600 dark:text-slate-400">
            Appearance
          </span>
          <button
            type="button"
            onClick={onToggleDarkMode}
            className="inline-flex items-center gap-1.5 rounded-xl border border-white/80 bg-white/65 px-2.5 py-1.5 text-xs font-medium text-slate-700 shadow-xs transition-all hover:bg-white/90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 whitespace-nowrap shrink-0 dark:border-white/12 dark:bg-white/8 dark:text-slate-200 dark:hover:bg-white/15"
          >
            {darkMode ? (
              <>
                <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Light</span>
              </>
            ) : (
              <>
                <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Dark</span>
              </>
            )}
          </button>
        </div>

        <div className="text-xs text-slate-500 dark:text-slate-400">
          <p className="font-medium text-slate-700 dark:text-slate-300">
            Backend: virustotal.com
          </p>
          <p className="mt-0.5">
            {apiConfigured === null
              ? 'Checking API configuration'
              : apiConfigured
                ? 'API key configured'
                : 'API key required'}
          </p>
        </div>
      </div>
    </aside>
  );
}
