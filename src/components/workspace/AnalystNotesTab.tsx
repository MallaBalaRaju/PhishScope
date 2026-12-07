import React, { useState } from 'react';
import { 
  FileEdit, 
  Printer, 
  Download, 
  Save, 
  Check, 
  FileText
} from 'lucide-react';
import { EmailAnalysis } from '../../types/forensics';

interface AnalystNotesTabProps {
  analysis: EmailAnalysis;
  onUpdateAnalysis: (updated: EmailAnalysis) => void;
  onOpenReportModal: () => void;
}

export const AnalystNotesTab: React.FC<AnalystNotesTabProps> = ({
  analysis,
  onUpdateAnalysis,
  onOpenReportModal
}) => {
  const [notes, setNotes] = useState(analysis.analystNotes || '');
  const [isSaved, setIsSaved] = useState(false);

  const handleSaveNotes = async () => {
    try {
      const res = await fetch(`/api/analyses/${analysis.analysisId}/notes`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes })
      });
      if (res.ok) {
        setIsSaved(true);
        setTimeout(() => setIsSaved(false), 2000);
        onUpdateAnalysis({
          ...analysis,
          analystNotes: notes
        });
      }
    } catch (err) {
      console.error('Failed to save notes:', err);
    }
  };

  const handleDownloadJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(analysis, null, 2));
    const dlAnchor = document.createElement('a');
    dlAnchor.setAttribute('href', dataStr);
    dlAnchor.setAttribute('download', `phishscope_report_${analysis.analysisId.slice(0, 8)}.json`);
    dlAnchor.click();
  };

  return (
    <div className="space-y-6">
      {/* Analyst Case Notes */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <FileEdit className="w-4 h-4 text-[#111827]" />
            <h3 className="text-xs font-semibold text-[#111827]">
              Analyst Case Notes (Session Scoped)
            </h3>
          </div>
          <button
            onClick={handleSaveNotes}
            className="px-4 py-1.5 text-xs font-semibold text-white bg-[#111827] hover:bg-[#1F2937] rounded-full transition-colors flex items-center gap-1.5"
          >
            {isSaved ? <Check className="w-3.5 h-3.5" /> : <Save className="w-3.5 h-3.5" />}
            <span>{isSaved ? 'Saved to Session' : 'Save Notes'}</span>
          </button>
        </div>

        <p className="text-xs text-[#6B7280]">
          Document your forensic conclusions, user interviews, firewall correlation, or ticketing references. These notes are preserved in the current browser session.
        </p>

        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder="Enter investigation observations, SOC ticket ID, remediation actions taken..."
          rows={7}
          className="w-full p-3.5 bg-[#F8F9FA] border border-gray-300 rounded-xl text-xs font-sans text-[#111827] placeholder:text-gray-400 focus:outline-none focus:border-[#111827] focus:bg-white leading-relaxed"
        />
      </div>

      {/* Export & Reporting Actions */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <h3 className="text-xs font-semibold text-[#111827] flex items-center gap-2">
          <FileText className="w-4 h-4 text-[#111827]" />
          <span>Report Generation &amp; Evidence Export</span>
        </h3>

        <p className="text-xs text-[#6B7280]">
          Generate a formal cybersecurity investigation report with full evidence provenance, candidate routing IPs, authentication alignment, and analyst findings.
        </p>

        <div className="flex flex-wrap gap-3 pt-1">
          <button
            onClick={onOpenReportModal}
            className="px-4 py-2 text-xs font-semibold text-[#111827] bg-white hover:bg-[#F3F4F6] border border-gray-200 rounded-full transition-colors flex items-center gap-2 shadow-2xs"
          >
            <Printer className="w-4 h-4 text-[#111827]" />
            <span>Generate Printable Forensic Report</span>
          </button>

          <button
            onClick={handleDownloadJson}
            className="px-4 py-2 text-xs font-semibold text-[#111827] bg-white hover:bg-[#F3F4F6] border border-gray-200 rounded-full transition-colors flex items-center gap-2 shadow-2xs"
          >
            <Download className="w-4 h-4 text-[#111827]" />
            <span>Export Structured JSON (RFC Evidence)</span>
          </button>
        </div>
      </div>
    </div>
  );
};
