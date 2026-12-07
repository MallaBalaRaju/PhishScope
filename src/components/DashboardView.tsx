import React, { useRef, useCallback } from 'react';
import {
  ShieldAlert, ShieldCheck, AlertTriangle, HelpCircle,
  Server, ArrowRight, UploadCloud, FileCode, Network,
  Zap, Eye, Clock, ChevronRight, TrendingUp, Sparkles
} from 'lucide-react';
import { SessionMetrics } from '../types/forensics';

interface DashboardViewProps {
  metrics: SessionMetrics;
  analyses: Array<{
    analysisId: string; createdAt: string; inputType: string;
    sourceFilename?: string; subject: string; sender: string;
    assessment: string; score: number; confidence: string;
    candidateIpsCount: number; urlsCount: number;
  }>;
  onSelectAnalysis: (id: string) => void;
  onNavigate: (tab: string) => void;
  onLoadSample: (fixtureId: string) => void;
}

/* ─── Subtle hover card hook ──────────────────────────────────────────── */
const useTilt = () => {
  const ref = useRef<HTMLDivElement>(null);
  const onMove = useCallback((e: React.MouseEvent<HTMLDivElement>) => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const x = (e.clientX - r.left) / r.width  - 0.5;
    const y = (e.clientY - r.top)  / r.height - 0.5;
    el.style.transform = `perspective(600px) rotateX(${-y * 4}deg) rotateY(${x * 4}deg) translateY(-1px)`;
  }, []);
  const onLeave = useCallback(() => {
    if (ref.current) ref.current.style.transform = '';
  }, []);
  return { ref, onMove, onLeave };
};

/* ─── Assessment pill ─────────────────────────────────────────────────── */
const Pill: React.FC<{ label: string }> = ({ label }) => {
  const map: Record<string, { t: string; bg: string; border: string; color: string }> = {
    likely_phishing:        { t: '⚠ Phishing',     bg: '#FEF2F2', border: '#FECACA', color: '#DC2626' },
    potentially_suspicious: { t: '◈ Suspicious',   bg: '#FFFBEB', border: '#FDE68A', color: '#D97706' },
    likely_legitimate:      { t: '✓ Legitimate',   bg: '#ECFDF5', border: '#A7F3D0', color: '#059669' },
    insufficient_evidence:  { t: '? Insufficient', bg: '#F3F4F6', border: '#E5E7EB', color: '#4B5563' },
  };
  const v = map[label] ?? { t: '~ Inconclusive', bg: '#F3F4F6', border: '#E5E7EB', color: '#4B5563' };
  return (
    <span style={{ background: v.bg, border: `1px solid ${v.border}`, color: v.color, fontSize: '10px', fontWeight: 700, padding: '2px 10px', borderRadius: '999px', letterSpacing: '0.05em', whiteSpace: 'nowrap' }}>
      {v.t}
    </span>
  );
};

/* ─── Score bar ───────────────────────────────────────────────────────── */
const ScoreBar: React.FC<{ score: number }> = ({ score }) => {
  const color = score >= 65 ? '#DC2626' : score >= 35 ? '#D97706' : '#059669';
  return (
    <div className="flex items-center gap-2.5">
      <div className="w-20 h-1.5 rounded-full overflow-hidden" style={{ background: '#E5E7EB' }}>
        <div style={{ width: `${score}%`, height: '100%', background: color, borderRadius: '999px', transition: 'width 0.8s cubic-bezier(0.16,1,0.3,1)' }} />
      </div>
      <span style={{ color, fontFamily: 'monospace', fontWeight: 800, fontSize: '12px' }}>{score}</span>
    </div>
  );
};

/* ─── Stat card ───────────────────────────────────────────────────────── */
const StatCard: React.FC<{
  label: string; value: number; sub: string; icon: React.ElementType;
  color: string; iconBg: string; iconBorder: string; delay: number;
}> = ({
  label, value, sub, icon: Icon, color, iconBg, iconBorder, delay
}) => {
  const { ref, onMove, onLeave } = useTilt();
  return (
    <div
      ref={ref}
      onMouseMove={onMove}
      onMouseLeave={onLeave}
      className="tilt-card cursor-default"
      style={{ animationDelay: `${delay}ms` }}
    >
      <div
        className="relative p-5 rounded-2xl overflow-hidden h-full"
        style={{
          background: '#FFFFFF',
          border: '1px solid #E5E7EB',
          boxShadow: '0 1px 2px rgba(0,0,0,0.04)',
          transition: 'box-shadow 0.2s ease, border-color 0.2s ease',
        }}
      >
        <div className="flex items-start justify-between mb-3">
          <div className="p-2 rounded-xl" style={{ background: iconBg, border: `1px solid ${iconBorder}` }}>
            <Icon className="w-4 h-4" style={{ color }} />
          </div>
          <span className="text-[9px] font-bold tracking-widest uppercase font-mono text-[#6B7280]">
            {sub}
          </span>
        </div>
        <div className="text-4xl font-black font-mono tabular-nums text-[#111827] mb-1">
          {value}
        </div>
        <div className="text-xs font-semibold text-[#52525B]">{label}</div>
      </div>
    </div>
  );
};

/* ─── Fixture card ────────────────────────────────────────────────────── */
const FixtureCard: React.FC<{
  id: string; title: string; desc: string; tag: string;
  color: string; tagBg: string; tagBorder: string; onLoad: (id: string) => void;
}> = ({
  id, title, desc, tag, color, tagBg, tagBorder, onLoad
}) => {
  const { ref, onMove, onLeave } = useTilt();
  return (
    <div ref={ref} onMouseMove={onMove} onMouseLeave={onLeave} className="tilt-card">
      <button
        onClick={() => onLoad(id)}
        className="relative w-full text-left p-5 rounded-2xl overflow-hidden transition-all"
        style={{
          background: '#FFFFFF',
          border: '1px solid #E5E7EB',
          boxShadow: '0 1px 2px rgba(0,0,0,0.04)',
        }}
        onMouseEnter={e => {
          (e.currentTarget as HTMLElement).style.borderColor = '#D1D5DB';
          (e.currentTarget as HTMLElement).style.background = '#F9FAFB';
        }}
        onMouseLeave={e => {
          (e.currentTarget as HTMLElement).style.borderColor = '#E5E7EB';
          (e.currentTarget as HTMLElement).style.background = '#FFFFFF';
        }}
      >
        <div className="mb-3">
          <span className="text-[9px] font-black tracking-[0.2em] uppercase px-2.5 py-1 rounded-full" style={{ background: tagBg, color, border: `1px solid ${tagBorder}` }}>
            {tag}
          </span>
        </div>
        <div className="text-sm font-bold text-[#111827] mb-1">{title}</div>
        <div className="text-xs leading-relaxed text-[#6B7280]">{desc}</div>
        <div className="mt-3 flex items-center gap-1 text-[11px] font-semibold text-[#111827]">
          Run Analysis <ChevronRight className="w-3.5 h-3.5" />
        </div>
      </button>
    </div>
  );
};

/* ─── Main Dashboard ──────────────────────────────────────────────────── */
export const DashboardView: React.FC<DashboardViewProps> = ({
  metrics, analyses, onSelectAnalysis, onNavigate, onLoadSample
}) => {
  const statCards = [
    { label: 'Analyzed',      value: metrics.totalAnalyzed,               sub: 'Session total',  icon: TrendingUp,    color: '#475569', iconBg: '#F1F5F9', iconBorder: '#E2E8F0', delay: 0   },
    { label: 'Phishing',      value: metrics.phishingCount,               sub: 'High risk',      icon: ShieldAlert,   color: '#DC2626', iconBg: '#FEF2F2', iconBorder: '#FECACA', delay: 60  },
    { label: 'Suspicious',    value: metrics.suspiciousCount,             sub: 'Anomalous',      icon: AlertTriangle, color: '#D97706', iconBg: '#FFFBEB', iconBorder: '#FDE68A', delay: 120 },
    { label: 'Legitimate',    value: metrics.legitimateCount,             sub: 'Auth passed',    icon: ShieldCheck,   color: '#059669', iconBg: '#ECFDF5', iconBorder: '#A7F3D0', delay: 180 },
    { label: 'Inconclusive',  value: metrics.inconclusiveCount,           sub: 'Partial data',   icon: HelpCircle,    color: '#64748B', iconBg: '#F8FAFC', iconBorder: '#E2E8F0', delay: 240 },
    { label: 'Auth Warnings', value: metrics.authenticationWarningsCount, sub: 'SPF/DKIM/DMARC', icon: Server,        color: '#475569', iconBg: '#F1F5F9', iconBorder: '#E2E8F0', delay: 300 },
  ];

  const fixtures = [
    { id: 'fixture-02-credential-phish',   title: 'Banking Credential Phish',  desc: 'SPF fail · Direct IP link · Anchor text mismatch',    tag: 'PHISHING',  color: '#DC2626', tagBg: '#FEF2F2', tagBorder: '#FECACA' },
    { id: 'fixture-03-routing-anomaly',    title: 'Forged Routing Chain',       desc: 'Negative transit time · Clock reversal · Relay hop',  tag: 'ANOMALY',   color: '#D97706', tagBg: '#FFFBEB', tagBorder: '#FDE68A' },
    { id: 'fixture-04-punycode-homoglyph', title: 'Punycode IDN Homoglyph',     desc: 'xn--pple-43d.com · Cyrillic lookalike domain',        tag: 'SPOOF',     color: '#475569', tagBg: '#F1F5F9', tagBorder: '#E2E8F0' },
    { id: 'fixture-01-legitimate',         title: 'Legitimate Newsletter',       desc: 'SPF/DKIM/DMARC pass · Clean routing chain',           tag: 'LEGIT',     color: '#059669', tagBg: '#ECFDF5', tagBorder: '#A7F3D0' },
  ];

  return (
    <div className="max-w-screen-xl mx-auto px-6 py-10 space-y-10 relative z-10">

      {/* ── Hero header ──────────────────────────────────────────── */}
      <div className="relative">
        <div className="relative">
          <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full mb-4" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>
            <Sparkles className="w-3.5 h-3.5 text-[#111827]" />
            <span className="text-[11px] font-bold tracking-widest uppercase text-[#111827]">Security Operations Console</span>
          </div>
          <h1 className="text-5xl font-black tracking-tight leading-none mb-3 text-[#111827]">
            <span>Email Threat</span>{' '}
            <span>Intelligence</span>
          </h1>
          <p className="text-sm text-[#52525B] max-w-lg leading-relaxed">
            RFC-compliant forensic analysis · SPF/DKIM/DMARC verification · Infrastructure intelligence · AI-powered threat classification
          </p>
        </div>
      </div>

      {/* ── Stat cards ───────────────────────────────────────────── */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        {statCards.map((s) => <StatCard key={s.label} {...s} />)}
      </div>

      {/* ── Main content ─────────────────────────────────────────── */}
      {analyses.length === 0 ? (
        /* ── Empty state ──────────────────────────────── */
        <div className="relative rounded-3xl overflow-hidden" style={{ border: '1px dashed #D1D5DB', background: '#F9FAFB' }}>
          <div className="relative py-20 px-6 text-center space-y-8">
            {/* Clean upload icon badge */}
            <div className="relative mx-auto w-24 h-24">
              <div
                className="relative w-24 h-24 rounded-full flex items-center justify-center"
                style={{
                  background: '#FFFFFF',
                  border: '1px solid #E5E7EB',
                  boxShadow: '0 1px 3px rgba(0,0,0,0.05)',
                }}
              >
                <UploadCloud className="w-9 h-9 text-[#111827] relative z-10" />
              </div>
            </div>

            <div className="max-w-md mx-auto space-y-3">
              <h2 className="text-2xl font-black text-[#111827]">No Emails Analyzed</h2>
              <p className="text-sm text-[#6B7280] leading-relaxed">
                Upload an <code className="font-mono text-[#111827] px-1.5 py-0.5 rounded" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>.eml</code> file, paste email headers, or run a forensic test fixture below.
              </p>
            </div>

            <div className="flex flex-wrap justify-center gap-3">
              <button
                onClick={() => onNavigate('ingestion')}
                className="flex items-center gap-2 px-7 py-3 rounded-full text-sm font-semibold transition-colors"
                style={{ background: '#111827', color: '#FFFFFF', boxShadow: '0 1px 2px rgba(0,0,0,0.06)' }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#1F2937'; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = '#111827'; }}
              >
                <Zap className="w-4 h-4" /> Analyze Email
              </button>
              <button
                onClick={() => onLoadSample('fixture-02-credential-phish')}
                className="flex items-center gap-2 px-7 py-3 rounded-full text-sm font-semibold transition-colors"
                style={{ background: '#FFFFFF', border: '1px solid #E5E7EB', color: '#111827' }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#F3F4F6'; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = '#FFFFFF'; }}
              >
                <Eye className="w-4 h-4" /> Load Sample
              </button>
            </div>
          </div>
        </div>
      ) : (
        /* ── Analysis table ───────────────────────────── */
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-black text-[#111827]">Session Analyses</h2>
            <button
              onClick={() => onNavigate('correlation')}
              className="flex items-center gap-1.5 text-xs font-semibold transition-colors text-[#111827] hover:text-[#52525B]"
            >
              <Network className="w-3.5 h-3.5" /> Correlation Graph <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="rounded-2xl overflow-hidden" style={{ border: '1px solid #E5E7EB', background: '#FFFFFF', boxShadow: '0 1px 2px rgba(0,0,0,0.04)' }}>
            {/* Header row */}
            <div className="grid grid-cols-[1fr_200px_140px_140px_60px_80px] gap-4 px-6 py-3" style={{ borderBottom: '1px solid #E5E7EB', background: '#F9FAFB' }}>
              {['Subject', 'Sender', 'Assessment', 'Risk', 'IPs', ''].map((h, i) => (
                <span key={i} className="text-[9px] font-black uppercase tracking-[0.2em] font-mono text-[#6B7280]">{h}</span>
              ))}
            </div>

            {analyses.map((a, idx) => (
              <div
                key={a.analysisId}
                onClick={() => onSelectAnalysis(a.analysisId)}
                className="grid grid-cols-[1fr_200px_140px_140px_60px_80px] gap-4 items-center px-6 py-4 cursor-pointer transition-all group"
                style={{ borderBottom: idx < analyses.length - 1 ? '1px solid #F3F4F6' : '' }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#F9FAFB'; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = ''; }}
              >
                <div>
                  <div className="text-sm font-semibold text-[#111827] truncate transition-colors">{a.subject}</div>
                  <div className="flex items-center gap-1 mt-0.5 text-[10px] font-mono text-[#6B7280]">
                    <Clock className="w-3 h-3" /> {new Date(a.createdAt).toLocaleTimeString()}
                  </div>
                </div>
                <div className="text-xs font-mono truncate text-[#52525B]">{a.sender}</div>
                <div><Pill label={a.assessment} /></div>
                <div><ScoreBar score={a.score} /></div>
                <div className="text-xs font-mono text-center text-[#52525B]">{a.candidateIpsCount}</div>
                <div>
                  <button
                    onClick={e => { e.stopPropagation(); onSelectAnalysis(a.analysisId); }}
                    className="flex items-center gap-1 px-3 py-1.5 rounded-full text-[11px] font-bold transition-all"
                    style={{ color: '#111827', background: '#F3F4F6', border: '1px solid #E5E7EB' }}
                    onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#E5E7EB'; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = '#F3F4F6'; }}
                  >
                    Open <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ── Fixtures ─────────────────────────────────────────────── */}
      <div className="space-y-5">
        <div className="flex items-center gap-3">
          <div className="p-2 rounded-lg" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>
            <FileCode className="w-4 h-4 text-[#111827]" />
          </div>
          <div>
            <h3 className="text-sm font-black text-[#111827]">Forensic Test Fixtures</h3>
            <p className="text-xs text-[#6B7280]">Standardized synthetic cases for pipeline validation</p>
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {fixtures.map(f => <FixtureCard key={f.id} {...f} onLoad={onLoadSample} />)}
        </div>
      </div>
    </div>
  );
};
