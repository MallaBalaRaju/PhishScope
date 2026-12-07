import React, { useState } from 'react';
import { ShieldAlert, Trash2, Menu, X, Zap } from 'lucide-react';

interface NavbarProps {
  currentTab: string;
  onSelectTab: (tab: string) => void;
  analysesCount: number;
  onClearSession: () => void;
  onNewAnalysis: () => void;
}

const NAV = [
  { id: 'dashboard',   label: 'Dashboard' },
  { id: 'ingestion',   label: 'Ingest' },
  { id: 'workspace',   label: 'Workspace' },
  { id: 'correlation', label: 'Correlation' },
  { id: 'tests',       label: 'Tests' },
  { id: 'settings',    label: 'Settings' },
];

export const Navbar: React.FC<NavbarProps> = ({
  currentTab, onSelectTab, analysesCount, onClearSession, onNewAnalysis
}) => {
  const [open, setOpen] = useState(false);

  return (
    <header className="fixed top-0 left-0 right-0 z-50">
      <div
        className="glass-dark border-b"
        style={{ borderColor: '#E5E7EB' }}
      >
        <div className="max-w-screen-2xl mx-auto px-6 h-[60px] flex items-center justify-between gap-6">

          {/* ── Logo ───────────────────────────────────────────────── */}
          <button
            onClick={() => onSelectTab('dashboard')}
            className="flex items-center gap-3 group shrink-0"
          >
            <div
              className="relative w-9 h-9 flex items-center justify-center rounded-xl transition-colors"
              style={{
                background: '#F3F4F6',
                border: '1px solid #E5E7EB',
              }}
            >
              <ShieldAlert className="w-5 h-5 text-[#111827] relative z-10" />
            </div>

            <div className="leading-none text-left">
              <div className="text-sm font-black tracking-tight text-[#111827] group-hover:text-black transition-colors">
                PhishScope
              </div>
              <div className="text-[9px] font-mono tracking-[0.3em] uppercase text-[#6B7280]">
                forensics
              </div>
            </div>
          </button>

          {/* ── Nav ────────────────────────────────────────────────── */}
          <nav className="hidden lg:flex items-center gap-1">
            {NAV.map(({ id, label }) => {
              const active = currentTab === id;
              return (
                <button
                  key={id}
                  onClick={() => onSelectTab(id)}
                  className="relative px-4 py-2 text-xs font-semibold rounded-full transition-all duration-150 group"
                  style={active ? {
                    color: '#111827',
                    background: '#F3F4F6',
                    border: '1px solid #E5E7EB',
                  } : {
                    color: '#6B7280',
                    border: '1px solid transparent',
                  }}
                  onMouseEnter={e => {
                    if (!active) {
                      (e.currentTarget as HTMLElement).style.color = '#111827';
                      (e.currentTarget as HTMLElement).style.background = '#F8F9FA';
                    }
                  }}
                  onMouseLeave={e => {
                    if (!active) {
                      (e.currentTarget as HTMLElement).style.color = '#6B7280';
                      (e.currentTarget as HTMLElement).style.background = '';
                    }
                  }}
                >
                  <span className="relative z-10 transition-colors">
                    {label}
                  </span>
                  {id === 'workspace' && analysesCount > 0 && (
                    <span
                      className="ml-1.5 inline-flex items-center justify-center w-4 h-4 text-[9px] font-bold rounded-full"
                      style={{
                        background: '#111827',
                        color: '#FFFFFF',
                      }}
                    >
                      {analysesCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* ── Actions ─────────────────────────────────────────────── */}
          <div className="flex items-center gap-2 shrink-0">
            {/* Live dot */}
            <div className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-full" style={{ background: '#ECFDF5', border: '1px solid #A7F3D0' }}>
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-500 opacity-60" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-600" />
              </span>
              <span className="text-[9px] font-bold tracking-widest font-mono text-[#059669]">LIVE</span>
            </div>

            {analysesCount > 0 && (
              <button
                onClick={onClearSession}
                className="flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-full transition-all"
                style={{ color: '#6B7280', background: '#FFFFFF', border: '1px solid #E5E7EB' }}
                onMouseEnter={e => {
                  (e.currentTarget as HTMLElement).style.color = '#DC2626';
                  (e.currentTarget as HTMLElement).style.background = '#FEF2F2';
                  (e.currentTarget as HTMLElement).style.borderColor = '#FECACA';
                }}
                onMouseLeave={e => {
                  (e.currentTarget as HTMLElement).style.color = '#6B7280';
                  (e.currentTarget as HTMLElement).style.background = '#FFFFFF';
                  (e.currentTarget as HTMLElement).style.borderColor = '#E5E7EB';
                }}
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Clear</span>
              </button>
            )}

            {/* CTA button */}
            <button
              onClick={onNewAnalysis}
              className="relative flex items-center gap-2 px-5 py-2 text-xs font-semibold tracking-wide rounded-full overflow-hidden transition-all"
              style={{
                background: '#111827',
                color: '#FFFFFF',
                boxShadow: '0 1px 2px rgba(0,0,0,0.06)',
              }}
              onMouseEnter={e => {
                (e.currentTarget as HTMLElement).style.background = '#1F2937';
              }}
              onMouseLeave={e => {
                (e.currentTarget as HTMLElement).style.background = '#111827';
              }}
            >
              <Zap className="w-3.5 h-3.5" />
              Analyze
            </button>

            {/* Mobile toggle */}
            <button
              className="lg:hidden p-2 rounded-xl"
              style={{ color: '#52525B', border: '1px solid #E5E7EB', background: '#FFFFFF' }}
              onClick={() => setOpen(!open)}
            >
              {open ? <X className="w-4 h-4" /> : <Menu className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Mobile menu */}
        {open && (
          <div className="lg:hidden px-6 pb-4 pt-2 space-y-1 bg-white" style={{ borderTop: '1px solid #E5E7EB' }}>
            {NAV.map(({ id, label }) => (
              <button
                key={id}
                onClick={() => { onSelectTab(id); setOpen(false); }}
                className="w-full text-left px-4 py-2.5 rounded-xl text-sm font-semibold transition-all"
                style={{
                  color: currentTab === id ? '#111827' : '#6B7280',
                  background: currentTab === id ? '#F3F4F6' : 'transparent',
                  border: currentTab === id ? '1px solid #E5E7EB' : '1px solid transparent',
                }}
              >
                {label}
              </button>
            ))}
          </div>
        )}
      </div>
    </header>
  );
};
