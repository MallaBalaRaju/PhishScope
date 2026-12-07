import React from 'react';
import { 
  Link2, 
  Paperclip, 
  AlertOctagon
} from 'lucide-react';
import { EmailAnalysis } from '../../types/forensics';

interface ContentUrlsTabProps {
  analysis: EmailAnalysis;
}

export const ContentUrlsTab: React.FC<ContentUrlsTabProps> = ({ analysis }) => {
  const { contentFindings } = analysis;
  const { urls, attachments, suspiciousIndicators } = contentFindings;

  return (
    <div className="space-y-6">
      {/* Extracted URLs Section */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Link2 className="w-4 h-4 text-[#111827]" />
            <h3 className="text-xs font-semibold text-[#111827]">
              Extracted Hyperlinks &amp; Domain Targets ({urls.length})
            </h3>
          </div>
          <span className="text-xs font-mono text-[#6B7280]">
            Defanged for Safe Analyst Review
          </span>
        </div>

        <p className="text-xs text-[#6B7280]">
          URLs are extracted safely from HTML anchors and plain text bodies without resolving or executing client scripts. All destination targets are defanged (<code className="font-mono text-[#111827] bg-[#F3F4F6] px-1 rounded">hxxp://</code> and <code className="font-mono text-[#111827] bg-[#F3F4F6] px-1 rounded">[.]</code>) to prevent accidental execution.
        </p>

        {urls.length === 0 ? (
          <div className="text-xs text-[#6B7280] italic p-3 bg-[#F8F9FA] rounded-xl border border-gray-200">
            No hyperlinks were detected in the message text or HTML.
          </div>
        ) : (
          <div className="border border-gray-200 rounded-xl overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F9FAFB] text-[#6B7280] border-b border-gray-200 font-mono">
                <tr>
                  <th className="py-2.5 px-3">Defanged URL Target</th>
                  <th className="py-2.5 px-3">Domain</th>
                  <th className="py-2.5 px-3">Visual Anchor Text</th>
                  <th className="py-2.5 px-3">Threat Flags</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 bg-white">
                {urls.map((u, idx) => (
                  <tr key={idx} className={u.isMismatch ? 'bg-rose-50/70' : ''}>
                    <td className="py-2.5 px-3 font-mono text-[#111827] max-w-sm truncate" title={u.defangedUrl}>
                      {u.defangedUrl}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#52525B] font-semibold">
                      {u.domain}
                    </td>
                    <td className="py-2.5 px-3 text-[#374151] max-w-xs truncate font-sans">
                      {u.displayText ? (
                        <span className={u.isMismatch ? 'text-rose-700 font-semibold underline' : ''}>
                          {u.displayText}
                        </span>
                      ) : (
                        <span className="text-[#9CA3AF] italic">None (Plain URL)</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      {u.suspiciousFlags.length === 0 ? (
                        <span className="text-emerald-700 font-mono text-[11px] font-medium">Nominal</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {u.isMismatch && (
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-rose-200 bg-rose-50 text-rose-700 font-bold">
                              Anchor Divergence
                            </span>
                          )}
                          {u.isIpBased && (
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-rose-200 bg-rose-50 text-rose-700">
                              Direct IP Host
                            </span>
                          )}
                          {u.isPunycode && (
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-amber-200 bg-amber-50 text-amber-700">
                              Punycode IDN
                            </span>
                          )}
                          {u.isShortener && (
                            <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-amber-200 bg-amber-50 text-amber-700">
                              URL Shortener
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Attachments Metadata & Hash Section */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Paperclip className="w-4 h-4 text-[#111827]" />
            <h3 className="text-xs font-semibold text-[#111827]">
              MIME Attachments &amp; Cryptographic Checksums ({attachments.length})
            </h3>
          </div>
          <span className="text-xs font-mono text-[#6B7280]">
            Never Executed · Zero Disk Retention
          </span>
        </div>

        {attachments.length === 0 ? (
          <div className="text-xs text-[#6B7280] italic p-3 bg-[#F8F9FA] rounded-xl border border-gray-200">
            No MIME attachments present in this message.
          </div>
        ) : (
          <div className="border border-gray-200 rounded-xl overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F9FAFB] text-[#6B7280] border-b border-gray-200 font-mono">
                <tr>
                  <th className="py-2.5 px-3">Filename</th>
                  <th className="py-2.5 px-3">Content Type</th>
                  <th className="py-2.5 px-3 text-right">Size</th>
                  <th className="py-2.5 px-3">SHA-256 Checksum</th>
                  <th className="py-2.5 px-3">Risk Assessment</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200 bg-white">
                {attachments.map((att, idx) => (
                  <tr key={idx} className={att.isSuspiciousExtension ? 'bg-rose-50/70' : ''}>
                    <td className="py-2.5 px-3 font-mono font-medium text-[#111827]">
                      {att.filename}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#6B7280]">
                      {att.contentType}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#374151]">
                      {(att.size / 1024).toFixed(1)} KB
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-[#52525B] max-w-xs truncate" title={att.checksumSha256}>
                      {att.checksumSha256}
                    </td>
                    <td className="py-2.5 px-3">
                      {att.isSuspiciousExtension ? (
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border border-rose-200 bg-rose-50 text-rose-700 font-bold">
                          Dangerous Executable / Script
                        </span>
                      ) : (
                        <span className="text-[10px] font-mono text-emerald-700 font-medium">
                          Standard Format
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Social Engineering & Language Heuristics */}
      {suspiciousIndicators.length > 0 && (
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#111827]">
            <AlertOctagon className="w-4 h-4 text-amber-600" />
            <span>Social Engineering &amp; Coercion Cues ({suspiciousIndicators.length})</span>
          </div>

          <div className="space-y-2">
            {suspiciousIndicators.map((ind, idx) => (
              <div key={idx} className="p-3 bg-[#F8F9FA] rounded-xl border border-gray-200 text-xs space-y-1">
                <div className="font-mono text-amber-700 font-semibold">
                  [{ind.findingType}] {ind.value}
                </div>
                <p className="text-[#374151] font-sans">
                  {ind.explanation}
                </p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
