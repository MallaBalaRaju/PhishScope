import React, { useState, useRef } from 'react';
import {
  UploadCloud, FileText, FlaskConical, Lock,
  AlertCircle, Loader2, ArrowRight, Zap, CheckCircle2
} from 'lucide-react';

interface IngestionViewProps {
  onAnalyzeRaw: (content: string, filename?: string, isFile?: boolean) => Promise<void>;
  onLoadFixture: (fixtureId: string) => Promise<void>;
  fixtures: Array<{ id: string; name: string; category: string; description: string; expectedLabel: string }>;
  isLoading: boolean;
}

const labelMap: Record<string, { color: string; bg: string; border: string; label: string }> = {
  likely_phishing:        { color: '#DC2626', bg: '#FEF2F2', border: '#FECACA', label: 'PHISHING'   },
  potentially_suspicious: { color: '#D97706', bg: '#FFFBEB', border: '#FDE68A', label: 'SUSPICIOUS' },
  likely_legitimate:      { color: '#059669', bg: '#ECFDF5', border: '#A7F3D0', label: 'LEGIT'      },
};

export const IngestionView: React.FC<IngestionViewProps> = ({
  onAnalyzeRaw, onLoadFixture, fixtures, isLoading
}) => {
  const [mode, setMode] = useState<'upload' | 'paste' | 'fixtures'>('upload');
  const [text, setText] = useState('');
  const [drag, setDrag] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const handleFile = (file: File) => {
    setErr(null);
    if (!['eml','txt','msg'].some(ext => file.name.endsWith(`.${ext}`))) {
      setErr('Unsupported type. Upload an RFC 5322 .eml or raw text file.');
      return;
    }
    if (file.size > 15 * 1024 * 1024) { setErr('File exceeds 15 MB limit.'); return; }
    const reader = new FileReader();
    reader.onload = async (e) => { const c = e.target?.result as string; if (c) await onAnalyzeRaw(c, file.name, true); };
    reader.onerror = () => setErr('Error reading file.');
    reader.readAsText(file);
  };

  const modes = [
    { id: 'upload'   as const, label: 'Upload .eml',   icon: UploadCloud },
    { id: 'paste'    as const, label: 'Paste Email',   icon: FileText },
    { id: 'fixtures' as const, label: 'Test Fixtures', icon: FlaskConical },
  ];

  return (
    <div className="max-w-2xl mx-auto px-6 py-12 space-y-8 relative z-10">

      {/* Header */}
      <div>
        <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full mb-4" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>
          <Zap className="w-3.5 h-3.5 text-[#111827]" />
          <span className="text-[11px] font-bold tracking-widest uppercase text-[#111827]">Email Ingestion</span>
        </div>
        <h1 className="text-4xl font-black text-[#111827] tracking-tight">Analyze an Email</h1>
        <p className="text-sm mt-2 leading-relaxed text-[#6B7280]">
          Upload raw MIME, paste headers, or run a forensic benchmark.
        </p>
      </div>

      {/* Privacy banner */}
      <div className="relative p-5 rounded-2xl overflow-hidden" style={{ background: '#F8F9FA', border: '1px solid #E5E7EB' }}>
        <div className="flex gap-3">
          <div className="p-2 rounded-xl shrink-0" style={{ background: '#FFFFFF', border: '1px solid #E5E7EB' }}>
            <Lock className="w-4 h-4 text-[#111827]" />
          </div>
          <div>
            <div className="text-sm font-bold text-[#111827] mb-1">Zero Disk Retention</div>
            <p className="text-xs leading-relaxed text-[#6B7280]">
              All data processed in-memory only. Never written to disk, never used for training. Wiped on session close.
            </p>
          </div>
        </div>
      </div>

      {/* Mode selector */}
      <div className="relative p-1.5 rounded-2xl" style={{ background: '#F3F4F6', border: '1px solid #E5E7EB' }}>
        {/* Sliding indicator */}
        <div
          className="absolute top-1.5 h-[calc(100%-12px)] rounded-xl transition-all duration-300"
          style={{
            width: `calc(${100/3}% - 4px)`,
            left: `calc(${modes.findIndex(m => m.id === mode) * (100/3)}% + 2px)`,
            background: '#FFFFFF',
            border: '1px solid #E5E7EB',
            boxShadow: '0 1px 2px rgba(0,0,0,0.05)',
          }}
        />
        <div className="relative grid grid-cols-3 gap-1">
          {modes.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              onClick={() => setMode(id)}
              className="flex items-center justify-center gap-2 py-2.5 rounded-xl text-xs font-bold transition-all"
              style={{ color: mode === id ? '#111827' : '#6B7280' }}
            >
              <Icon className="w-3.5 h-3.5" /> {label}
            </button>
          ))}
        </div>
      </div>

      {/* ── Upload mode ─────────────────────────────────────────── */}
      {mode === 'upload' && (
        <div className="space-y-4">
          <div
            onDragOver={e => { e.preventDefault(); setDrag(true); }}
            onDragLeave={() => setDrag(false)}
            onDrop={e => { e.preventDefault(); setDrag(false); if (e.dataTransfer.files?.[0]) handleFile(e.dataTransfer.files[0]); }}
            onClick={() => !isLoading && fileRef.current?.click()}
            className="relative rounded-3xl overflow-hidden cursor-pointer transition-all duration-200"
            style={{
              border: `1px dashed ${drag ? '#111827' : '#D1D5DB'}`,
              background: drag ? '#F3F4F6' : '#F9FAFB',
            }}
          >
            <input ref={fileRef} type="file" accept=".eml,.txt,.msg" className="hidden" onChange={e => e.target.files?.[0] && handleFile(e.target.files[0])} />

            <div className="py-20 flex flex-col items-center gap-6">
              {isLoading ? (
                <>
                  <div className="relative">
                    <div className="relative w-20 h-20 rounded-full flex items-center justify-center" style={{ background: '#FFFFFF', border: '1px solid #E5E7EB', boxShadow: '0 1px 3px rgba(0,0,0,0.06)' }}>
                      <Loader2 className="w-8 h-8 text-[#111827] animate-spin" />
                    </div>
                  </div>
                  <div className="text-center">
                    <div className="text-base font-bold text-[#111827] mb-1">Analyzing...</div>
                    <div className="text-xs font-mono text-[#6B7280]">Parsing MIME · SPF/DKIM · DNS · ML inference</div>
                  </div>
                </>
              ) : (
                <>
                  <div
                    className="relative w-20 h-20 rounded-2xl flex items-center justify-center"
                    style={{
                      background: '#FFFFFF',
                      border: '1px solid #E5E7EB',
                      boxShadow: '0 1px 3px rgba(0,0,0,0.05)',
                    }}
                  >
                    <UploadCloud className="w-9 h-9 relative z-10 text-[#111827] transition-colors" />
                  </div>
                  <div className="text-center">
                    <div className="text-base font-bold text-[#111827] mb-2">
                      Drop <span className="font-mono px-1.5 py-0.5 rounded bg-[#F3F4F6] border border-[#E5E7EB]">.eml</span> file here
                    </div>
                    <div className="text-xs mb-4 text-[#6B7280]">or click to browse — up to 15 MB</div>
                    <div className="flex justify-center gap-6 text-[10px] font-mono text-[#6B7280]">
                      {['.eml', '.txt', '.msg'].map(ext => (
                        <span key={ext} className="flex items-center gap-1.5">
                          <CheckCircle2 className="w-3 h-3" /> {ext}
                        </span>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>

          {err && (
            <div className="flex items-center gap-2.5 p-4 rounded-xl text-sm" style={{ background: '#FEF2F2', border: '1px solid #FECACA', color: '#DC2626' }}>
              <AlertCircle className="w-4 h-4 shrink-0" /> {err}
            </div>
          )}
        </div>
      )}

      {/* ── Paste mode ──────────────────────────────────────────── */}
      {mode === 'paste' && (
        <div className="space-y-4">
          <div className="grid grid-cols-3 gap-3">
            {[
              { title: 'Full Message',   desc: 'Headers + body'        },
              { title: 'Headers Only',   desc: 'SMTP routing analysis' },
              { title: 'Body Only',      desc: 'URL & content scan'    },
            ].map(tip => (
              <div key={tip.title} className="p-3 rounded-xl" style={{ background: '#FFFFFF', border: '1px solid #E5E7EB' }}>
                <div className="text-[11px] font-bold mb-0.5 text-[#111827]">{tip.title}</div>
                <div className="text-[10px] text-[#6B7280]">{tip.desc}</div>
              </div>
            ))}
          </div>

          <div className="relative">
            <textarea
              value={text}
              onChange={e => setText(e.target.value)}
              placeholder="Paste raw email, RFC 5322 headers, or body text…"
              rows={16}
              className="w-full p-5 rounded-2xl text-xs font-mono leading-relaxed resize-none focus:outline-none transition-all placeholder:text-[#9CA3AF]"
              style={{
                background: '#FFFFFF',
                border: '1px solid #D1D5DB',
                color: '#111827',
                caretColor: '#111827',
              }}
              onFocus={e => { (e.target as HTMLElement).style.borderColor = '#111827'; (e.target as HTMLElement).style.boxShadow = '0 0 0 3px rgba(17,24,39,0.06)'; }}
              onBlur={e => { (e.target as HTMLElement).style.borderColor = '#D1D5DB'; (e.target as HTMLElement).style.boxShadow = ''; }}
            />
            <div className="absolute bottom-4 left-5 text-[9px] font-mono text-[#9CA3AF]">
              {text.length.toLocaleString()} chars
            </div>
          </div>

          <div className="flex justify-end">
            <button
              onClick={() => text.trim() && onAnalyzeRaw(text.trim(), 'pasted.eml', false)}
              disabled={isLoading || !text.trim()}
              className="flex items-center gap-2.5 px-8 py-3 rounded-full text-sm font-semibold transition-all"
              style={{
                background: '#111827',
                color: '#FFFFFF',
                opacity: (isLoading || !text.trim()) ? 0.4 : 1,
                cursor: (isLoading || !text.trim()) ? 'not-allowed' : 'pointer',
              }}
            >
              {isLoading ? <><Loader2 className="w-4 h-4 animate-spin" /> Analyzing…</> : <><Zap className="w-4 h-4" /> Run Analysis <ArrowRight className="w-4 h-4" /></>}
            </button>
          </div>
        </div>
      )}

      {/* ── Fixtures mode ───────────────────────────────────────── */}
      {mode === 'fixtures' && (
        <div className="space-y-3">
          <p className="text-xs text-[#6B7280]">
            Pre-configured forensic fixtures let you test specific threat signatures without external samples.
          </p>
          {fixtures.map(f => {
            const lm = labelMap[f.expectedLabel] ?? { color: '#4B5563', bg: '#F3F4F6', border: '#E5E7EB', label: 'UNKNOWN' };
            return (
              <div
                key={f.id}
                className="group relative p-5 rounded-2xl overflow-hidden transition-all"
                style={{ background: '#FFFFFF', border: '1px solid #E5E7EB', boxShadow: '0 1px 2px rgba(0,0,0,0.04)' }}
                onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = '#D1D5DB'; (e.currentTarget as HTMLElement).style.background = '#F9FAFB'; }}
                onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = '#E5E7EB'; (e.currentTarget as HTMLElement).style.background = '#FFFFFF'; }}
              >
                <div className="relative flex items-center gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-3 mb-1.5 flex-wrap">
                      <span className="text-sm font-bold text-[#111827]">{f.name}</span>
                      <span className="text-[9px] font-black tracking-widest px-2.5 py-0.5 rounded-full" style={{ background: lm.bg, color: lm.color, border: `1px solid ${lm.border}` }}>
                        {lm.label}
                      </span>
                      <span className="text-[9px] font-mono uppercase tracking-widest text-[#6B7280]">
                        {f.category.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-[#6B7280]">{f.description}</p>
                  </div>
                  <button
                    onClick={() => onLoadFixture(f.id)}
                    disabled={isLoading}
                    className="shrink-0 flex items-center gap-2 px-5 py-2.5 rounded-full text-xs font-semibold transition-all"
                    style={{ background: '#111827', color: '#FFFFFF' }}
                    onMouseEnter={e => { (e.currentTarget as HTMLElement).style.background = '#1F2937'; }}
                    onMouseLeave={e => { (e.currentTarget as HTMLElement).style.background = '#111827'; }}
                  >
                    {isLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <><Zap className="w-3.5 h-3.5" /> Analyze</>}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
