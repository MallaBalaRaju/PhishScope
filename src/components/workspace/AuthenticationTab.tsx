import React from 'react';
import { 
  AlertTriangle, 
  HelpCircle, 
  Info,
  CheckCircle2,
  XCircle
} from 'lucide-react';
import { EmailAnalysis } from '../../types/forensics';

interface AuthenticationTabProps {
  analysis: EmailAnalysis;
}

export const AuthenticationTab: React.FC<AuthenticationTabProps> = ({ analysis }) => {
  const { authenticationFindings, envelope } = analysis;
  const { spf, dkim, dmarc, provenance } = authenticationFindings;

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'pass':
        return (
          <span className="flex items-center gap-1.5 text-xs font-mono font-bold text-emerald-700 bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-200">
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>PASS</span>
          </span>
        );
      case 'fail':
        return (
          <span className="flex items-center gap-1.5 text-xs font-mono font-bold text-rose-700 bg-rose-50 px-2.5 py-0.5 rounded-full border border-rose-200">
            <XCircle className="w-3.5 h-3.5" />
            <span>FAIL</span>
          </span>
        );
      case 'softfail':
        return (
          <span className="flex items-center gap-1.5 text-xs font-mono font-bold text-amber-700 bg-amber-50 px-2.5 py-0.5 rounded-full border border-amber-200">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>SOFTFAIL</span>
          </span>
        );
      case 'missing':
        return (
          <span className="flex items-center gap-1.5 text-xs font-mono font-medium text-[#52525B] bg-[#F3F4F6] px-2.5 py-0.5 rounded-full border border-gray-200">
            <HelpCircle className="w-3.5 h-3.5" />
            <span>MISSING</span>
          </span>
        );
      case 'not_independently_verified':
        return (
          <span className="flex items-center gap-1.5 text-xs font-mono font-medium text-blue-700 bg-blue-50 px-2.5 py-0.5 rounded-full border border-blue-200">
            <Info className="w-3.5 h-3.5" />
            <span>SIGNATURE PRESENT (UNVERIFIED)</span>
          </span>
        );
      default:
        return (
          <span className="text-xs font-mono text-[#374151] bg-[#F3F4F6] px-2.5 py-0.5 rounded-full border border-gray-200">
            {status.toUpperCase()}
          </span>
        );
    }
  };

  const getAlignmentBadge = (alignment: string) => {
    switch (alignment) {
      case 'strict':
      case 'aligned':
        return <span className="text-emerald-700 font-mono text-xs font-semibold">Aligned (Strict)</span>;
      case 'relaxed':
        return <span className="text-emerald-700 font-mono text-xs">Aligned (Relaxed)</span>;
      case 'misaligned':
        return <span className="text-rose-700 font-mono text-xs font-semibold">Misaligned</span>;
      default:
        return <span className="text-[#6B7280] font-mono text-xs">Inapplicable / N/A</span>;
    }
  };

  return (
    <div className="space-y-6">
      {/* Provenance Notice Banner */}
      <div className="p-4 bg-[#F8F9FA] border border-gray-200 rounded-2xl flex items-start gap-3">
        <Info className="w-5 h-5 text-[#111827] shrink-0 mt-0.5" />
        <div className="text-xs text-[#52525B] space-y-1">
          <div className="font-semibold text-[#111827]">
            Authentication Provenance Status: <span className="text-[#111827] font-mono uppercase">{provenance.replace(/_/g, ' ')}</span>
          </div>
          <p className="text-[#6B7280] leading-relaxed">
            Forensic distinction: Results shown here reflect evaluations recorded by the receiving Mail Transfer Agent in <code className="text-[#111827] bg-[#F3F4F6] px-1 rounded font-mono">Authentication-Results</code> and <code className="text-[#111827] bg-[#F3F4F6] px-1 rounded font-mono">Received-SPF</code> headers. Text headers are verified as they exist within the ingested message; cryptographic signature verification and live DNS re-validation require active authoritative network checks.
          </p>
        </div>
      </div>

      {/* Triad Grid: SPF, DKIM, DMARC */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {/* 1. SPF Card */}
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-[#52525B] font-bold">
              SPF (RFC 7208)
            </span>
            {getStatusBadge(spf.result)}
          </div>

          <div className="space-y-2 text-xs font-mono pt-1">
            <div>
              <span className="text-[#6B7280]">Evaluated Domain:</span>{' '}
              <span className="text-[#111827]">{spf.domain || 'None declared'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">Sending IP:</span>{' '}
              <span className="text-[#111827] font-semibold">{spf.ip || 'Unspecified in header'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">Identifier Alignment:</span>{' '}
              {getAlignmentBadge(spf.alignmentWithFrom)}
            </div>
          </div>

          <div className="pt-2 border-t border-gray-200 text-xs text-[#374151] font-sans leading-relaxed">
            {spf.note}
          </div>

          {spf.rawSnippet && (
            <details className="pt-1">
              <summary className="text-[11px] text-[#6B7280] hover:text-[#111827] cursor-pointer font-sans">
                Show Header Snippet
              </summary>
              <pre className="mt-1 p-2.5 bg-[#F8F9FA] border border-gray-200 rounded-lg text-[10px] text-[#374151] overflow-x-auto whitespace-pre-wrap font-mono">
                {spf.rawSnippet}
              </pre>
            </details>
          )}
        </div>

        {/* 2. DKIM Card */}
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-[#52525B] font-bold">
              DKIM (RFC 6376)
            </span>
            {getStatusBadge(dkim.result)}
          </div>

          <div className="space-y-2 text-xs font-mono pt-1">
            <div>
              <span className="text-[#6B7280]">Signing Domain (d=):</span>{' '}
              <span className="text-[#111827]">{dkim.domain || 'None declared'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">Selector (s=):</span>{' '}
              <span className="text-[#111827] font-semibold">{dkim.selector || 'None declared'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">Identifier Alignment:</span>{' '}
              {getAlignmentBadge(dkim.alignmentWithFrom)}
            </div>
          </div>

          <div className="pt-2 border-t border-gray-200 text-xs text-[#374151] font-sans leading-relaxed">
            {dkim.note}
          </div>

          {dkim.headerSnippet && (
            <details className="pt-1">
              <summary className="text-[11px] text-[#6B7280] hover:text-[#111827] cursor-pointer font-sans">
                Show Header Snippet
              </summary>
              <pre className="mt-1 p-2.5 bg-[#F8F9FA] border border-gray-200 rounded-lg text-[10px] text-[#374151] overflow-x-auto whitespace-pre-wrap font-mono">
                {dkim.headerSnippet}
              </pre>
            </details>
          )}
        </div>

        {/* 3. DMARC Card */}
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-[#52525B] font-bold">
              DMARC (RFC 7489)
            </span>
            {getStatusBadge(dmarc.result)}
          </div>

          <div className="space-y-2 text-xs font-mono pt-1">
            <div>
              <span className="text-[#6B7280]">Published Policy (p=):</span>{' '}
              <span className="text-[#111827] uppercase">{dmarc.policy || 'None specified'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">From Domain (Header):</span>{' '}
              <span className="text-[#111827] font-semibold">{envelope.from?.domain || 'Missing'}</span>
            </div>
            <div>
              <span className="text-[#6B7280]">Policy Alignment:</span>{' '}
              {getAlignmentBadge(dmarc.alignmentWithFrom)}
            </div>
          </div>

          <div className="pt-2 border-t border-gray-200 text-xs text-[#374151] font-sans leading-relaxed">
            {dmarc.note}
          </div>
        </div>
      </div>

      {/* Technical Limitations and Verification Disclaimers */}
      <div className="p-4 bg-[#F8F9FA] border border-gray-200 rounded-2xl space-y-2 text-xs text-[#6B7280]">
        <div className="font-semibold text-[#111827]">
          Standard RFC Authentication Constraints
        </div>
        <ul className="list-disc list-inside space-y-1 pl-1 text-[#6B7280]">
          <li>
            <strong className="text-[#374151]">SPF limitation:</strong> SPF only validates the envelope Return-Path domain, not the visible From header. Attackers often pass SPF by registering a throwaway domain for Return-Path while forging the visible From display.
          </li>
          <li>
            <strong className="text-[#374151]">DKIM limitation:</strong> A valid DKIM signature proves message integrity from the signing domain, but does not prevent spoofing if the signing domain does not match the From address (DMARC alignment failure).
          </li>
          <li>
            <strong className="text-[#374151]">DMARC role:</strong> DMARC bridges SPF and DKIM by enforcing that either SPF or DKIM must pass with identifier alignment matching the visible RFC 5322 From domain.
          </li>
        </ul>
      </div>
    </div>
  );
};
