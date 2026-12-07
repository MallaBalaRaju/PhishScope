import React, { useState } from 'react';
import {
  ShieldAlert, Layers, Key, Link2, Server, Network,
  Sparkles, FileEdit, ArrowLeft, Calendar, User, Download, ChevronRight
} from 'lucide-react';
import { EmailAnalysis } from '../types/forensics';
import { OverviewTab } from './workspace/OverviewTab';
import { HeaderForensicsTab } from './workspace/HeaderForensicsTab';
import { AuthenticationTab } from './workspace/AuthenticationTab';
import { ContentUrlsTab } from './workspace/ContentUrlsTab';
import { InfrastructureTab } from './workspace/InfrastructureTab';
import { GraphView } from './workspace/GraphView';
import { GeminiAssistantTab } from './workspace/GeminiAssistantTab';
import { AnalystNotesTab } from './workspace/AnalystNotesTab';
import { ExportModal } from './ExportModal';

interface InvestigationWorkspaceProps {
  analysis: EmailAnalysis;
  onUpdateAnalysis: (updated: EmailAnalysis) => void;
  onBackToDashboard: () => void;
  onOpenReportModal: () => void;
}

const TABS = [
  { id: 'overview', label: 'Overview',       icon: ShieldAlert },
  { id: 'headers',  label: 'Headers',        icon: Layers },
  { id: 'auth',     label: 'Auth',           icon: Key },
  { id: 'content',  label: 'URLs',           icon: Link2 },
  { id: 'infra',    label: 'Infrastructure', icon: Server },
  { id: 'graph',    label: 'Graph',          icon: Network },
  { id: 'ai',       label: 'AI Assistant',   icon: Sparkles },
  { id: 'notes',    label: 'Notes',          icon: FileEdit },
];

export const InvestigationWorkspace: React.FC<InvestigationWorkspaceProps> = ({
  analysis, onUpdateAnalysis, onBackToDashboard, onOpenReportModal
}) => {
  const [activeTab, setActiveTab] = useState('overview');
  const [exportOpen, setExportOpen] = useState(false);

  const score = analysis.overallAssessment.score;
  const scoreColor  = score >= 65 ? '#DC2626' : score >= 35 ? '#D97706' : '#059669';
  const scoreBg     = score >= 65 ? '#FEF2F2' : score >= 35 ? '#FFFBEB' : '#ECFDF5';
  const scoreBorder = score >= 65 ? '#FECACA' : score >= 35 ? '#FDE68A' : '#A7F3D0';
  const assessLabel = score >= 65 ? 'HIGH RISK' : score >= 35 ? 'SUSPICIOUS' : 'CLEAN';

  return (
    <div className="max-w-screen-xl mx-auto px-6 py-8 space-y-7 relative z-10">

      {/* ── Header ─────────────────────────────────────────────── */}
      <div>
        <button
          onClick={onBackToDashboard}
          className="inline-flex items-center gap-1.5 text-xs font-semibold mb-4 transition-colors text-[#6B7280] hover:text-[#111827]"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Dashboard <ChevronRight className="w-3 h-3" />
          <span className="text-[#111827]">Investigation</span>
        </button>

        <div className="relative p-6 rounded-3xl overflow-hidden" style={{ background: '#FFFFFF', border: '1px solid #E5E7EB', boxShadow: '0 1px 2px rgba(0,0,0,0.04)' }}>
          <div className="flex flex-col sm:flex-row sm:items-start gap-6">
            <div className="flex-1 min-w-0 space-y-3">
              <h1 className="text-xl font-black text-[#111827] leading-tight">
                {analysis.envelope.subject || 'Untitled Message'}
              </h1>
              <div className="flex flex-wrap gap-4 text-xs font-mono text-[#6B7280]">
                <span className="flex items-center gap-1.5">
                  <User className="w-3.5 h-3.5" /> {analysis.envelope.from?.address || 'Unknown'}
                </span>
                <span className="flex items-center gap-1.5">
                  <Calendar className="w-3.5 h-3.5" /> {analysis.envelope.date || analysis.createdAt}
                </span>
                <span className="font-mono text-[#52525B]">
                  ID:{analysis.analysisId.slice(0,8).toUpperCase()}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-4 shrink-0">
              {/* Score badge */}
              <div className="relative text-center">
                <div className="relative px-6 py-4 rounded-2xl" style={{ background: scoreBg, border: `1px solid ${scoreBorder}` }}>
                  <div className="text-[9px] font-black tracking-[0.25em] uppercase font-mono mb-1" style={{ color: scoreColor }}>Risk Score</div>
                  <div className="text-4xl font-black font-mono tabular-nums" style={{ color: scoreColor }}>{score}</div>
                  <div className="text-[9px] font-bold tracking-widest mt-1" style={{ color: scoreColor }}>{assessLabel}</div>
                </div>
              </div>

              <button
                onClick={() => setExportOpen(true)}
                className="flex items-center gap-2 px-4 py-2.5 rounded-full text-xs font-bold transition-all"
                style={{ background: '#FFFFFF', border: '1px solid #E5E7EB', color: '#111827' }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#F3F4F6'; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = '#FFFFFF'; }}
              >
                <Download className="w-3.5 h-3.5" /> Export
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* ── Tabs ───────────────────────────────────────────────── */}
      <div className="relative">
        {/* Background track */}
        <div className="flex gap-1.5 p-1.5 rounded-2xl no-scrollbar overflow-x-auto" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>
          {TABS.map(({ id, label, icon: Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                onClick={() => setActiveTab(id)}
                className="flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-bold whitespace-nowrap shrink-0 transition-all"
                style={active ? {
                  background: '#FFFFFF',
                  border: '1px solid #E5E7EB',
                  color: '#111827',
                  boxShadow: '0 1px 2px rgba(0,0,0,0.05)',
                } : {
                  border: '1px solid transparent',
                  color: '#6B7280',
                }}
                onMouseEnter={e => { if (!active) { (e.currentTarget as HTMLElement).style.background = 'rgba(255,255,255,0.6)'; (e.currentTarget as HTMLElement).style.color = '#111827'; } }}
                onMouseLeave={e => { if (!active) { (e.currentTarget as HTMLElement).style.background = ''; (e.currentTarget as HTMLElement).style.color = '#6B7280'; } }}
              >
                <Icon className={`w-3.5 h-3.5 ${active ? 'text-[#111827]' : ''}`} />
                {label}
              </button>
            );
          })}
        </div>
      </div>

      {/* ── Tab Content ────────────────────────────────────────── */}
      <div className="relative">
        {activeTab === 'overview' && <OverviewTab analysis={analysis} onNavigateTab={setActiveTab} />}
        {activeTab === 'headers'  && <HeaderForensicsTab analysis={analysis} />}
        {activeTab === 'auth'     && <AuthenticationTab analysis={analysis} />}
        {activeTab === 'content'  && <ContentUrlsTab analysis={analysis} />}
        {activeTab === 'infra'    && <InfrastructureTab analysis={analysis} />}
        {activeTab === 'graph'    && <GraphView nodes={analysis.graph.nodes} edges={analysis.graph.edges} title={`Graph: ${analysis.envelope.subject || analysis.analysisId.slice(0,8)}`} />}
        {activeTab === 'ai'       && <GeminiAssistantTab analysis={analysis} onUpdateAnalysis={onUpdateAnalysis} />}
        {activeTab === 'notes'    && <AnalystNotesTab analysis={analysis} onUpdateAnalysis={onUpdateAnalysis} onOpenReportModal={onOpenReportModal} />}
      </div>

      <ExportModal analysis={analysis} isOpen={exportOpen} onClose={() => setExportOpen(false)} />
    </div>
  );
};
