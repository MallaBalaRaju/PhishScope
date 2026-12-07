import React from 'react';
import { 
  CheckCircle2, 
  XCircle, 
  AlertCircle,
  Clock,
  Cpu
} from 'lucide-react';
import { EmailAnalysis } from '../../types/forensics';

interface OverviewTabProps {
  analysis: EmailAnalysis;
  onNavigateTab: (tab: string) => void;
}

export const OverviewTab: React.FC<OverviewTabProps> = ({
  analysis,
  onNavigateTab
}) => {
  const { overallAssessment, mlResult, envelope, limitations } = analysis;

  const getScoreColor = (score: number) => {
    if (score >= 65) return 'text-rose-800 border-rose-200 bg-rose-50';
    if (score >= 35) return 'text-amber-800 border-amber-200 bg-amber-50';
    return 'text-emerald-800 border-emerald-200 bg-emerald-50';
  };

  return (
    <div className="space-y-6">
      {/* Top Threat Assessment Banner */}
      <div className={`p-5 rounded-2xl border ${getScoreColor(overallAssessment.score)} flex flex-col md:flex-row md:items-center justify-between gap-4`}>
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono uppercase tracking-wider font-semibold opacity-90">
              Primary Threat Assessment
            </span>
            <span className="text-xs opacity-60">·</span>
            <span className="text-xs font-mono capitalize">
              Confidence: {overallAssessment.confidenceLevel}
            </span>
          </div>
          <div className="text-xl font-bold tracking-tight">
            {overallAssessment.label === 'likely_phishing' && 'Likely Phishing Email'}
            {overallAssessment.label === 'potentially_suspicious' && 'Potentially Suspicious Email'}
            {overallAssessment.label === 'likely_legitimate' && 'Likely Legitimate Email'}
            {overallAssessment.label === 'inconclusive' && 'Inconclusive Analysis'}
            {overallAssessment.label === 'insufficient_evidence' && 'Insufficient Forensic Evidence'}
          </div>
          <p className="text-xs opacity-90 max-w-2xl leading-relaxed">
            {overallAssessment.summary}
          </p>
        </div>

        <div className="text-right shrink-0">
          <div className="text-xs font-mono uppercase tracking-wider text-[#6B7280]">
            Evidence Risk Score
          </div>
          <div className="text-4xl font-extrabold font-mono tabular-nums">
            {overallAssessment.score}
            <span className="text-lg font-normal text-[#6B7280]">/100</span>
          </div>
        </div>
      </div>

      {/* Key Metadata Strip */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
        <div className="p-3.5 bg-white border border-gray-200 rounded-xl shadow-2xs">
          <div className="text-xs text-[#6B7280]">Sender Address (From)</div>
          <div className="text-xs font-mono text-[#111827] mt-1 truncate" title={envelope.from?.address}>
            {envelope.from?.address || 'Missing'}
          </div>
        </div>

        <div className="p-3.5 bg-white border border-gray-200 rounded-xl shadow-2xs">
          <div className="text-xs text-[#6B7280]">Return-Path (Envelope)</div>
          <div className="text-xs font-mono text-[#111827] mt-1 truncate" title={envelope.returnPath}>
            {envelope.returnPath || 'Missing'}
          </div>
        </div>

        <div className="p-3.5 bg-white border border-gray-200 rounded-xl shadow-2xs">
          <div className="text-xs text-[#6B7280]">Received Transit Hops</div>
          <div className="text-xs font-mono text-[#111827] mt-1">
            {analysis.forensicFindings.receivedHops.length} hops recorded
          </div>
        </div>

        <div className="p-3.5 bg-white border border-gray-200 rounded-xl shadow-2xs">
          <div className="text-xs text-[#6B7280]">Candidate Sending IPs</div>
          <div className="text-xs font-mono text-[#111827] mt-1">
            {analysis.forensicFindings.candidateSourceIps.length > 0 
              ? analysis.forensicFindings.candidateSourceIps[0].ip 
              : 'None identified'}
          </div>
        </div>
      </div>

      {/* Primary Risk vs Mitigating Factors */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Risk Factors */}
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center gap-2 text-rose-700 font-semibold text-xs">
            <XCircle className="w-4 h-4" />
            <span>Observed Threat Indicators ({overallAssessment.primaryRiskFactors.length})</span>
          </div>
          {overallAssessment.primaryRiskFactors.length === 0 ? (
            <div className="text-xs text-[#6B7280] italic">
              No critical threat indicators detected.
            </div>
          ) : (
            <ul className="space-y-2 text-xs text-[#374151]">
              {overallAssessment.primaryRiskFactors.map((factor, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="text-rose-600 font-mono text-[10px] mt-0.5">&bull;</span>
                  <span className="leading-relaxed">{factor}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {/* Mitigating Factors */}
        <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
          <div className="flex items-center gap-2 text-emerald-700 font-semibold text-xs">
            <CheckCircle2 className="w-4 h-4" />
            <span>Mitigating &amp; Corroborating Signals ({overallAssessment.mitigatingFactors.length})</span>
          </div>
          {overallAssessment.mitigatingFactors.length === 0 ? (
            <div className="text-xs text-[#6B7280] italic">
              No significant mitigating factors observed.
            </div>
          ) : (
            <ul className="space-y-2 text-xs text-[#374151]">
              {overallAssessment.mitigatingFactors.map((factor, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="text-emerald-600 font-mono text-[10px] mt-0.5">&bull;</span>
                  <span className="leading-relaxed">{factor}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Machine Learning Status Panel (Mandatory Architectural Decision 3.1 & Model Registry) */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#111827]">
            <Cpu className="w-4 h-4 text-[#111827]" />
            <span>Machine Learning Classification &amp; Adapter Provenance</span>
          </div>
          <div className="flex items-center gap-2">
            <span className={`text-[10px] font-mono px-2.5 py-0.5 rounded-full border ${
              mlResult.isExperimentallyValidated
                ? 'text-emerald-700 border-emerald-200 bg-emerald-50'
                : 'text-amber-700 border-amber-200 bg-amber-50'
            }`}>
              {mlResult.isExperimentallyValidated ? 'Validated Benchmark' : 'Unvalidated Research Adapter'}
            </span>
            <span className={`text-[10px] font-mono px-2.5 py-0.5 rounded-full border ${
              mlResult.mlConfigured 
                ? 'text-[#111827] border-gray-200 bg-[#F3F4F6]' 
                : 'text-[#6B7280] border-gray-200 bg-[#F8F9FA]'
            }`}>
              {mlResult.mlConfigured ? 'Model Active' : 'ML Unconfigured'}
            </span>
          </div>
        </div>

        <p className="text-xs text-[#6B7280] leading-relaxed">
          {mlResult.rationale}
        </p>

        {mlResult.mlConfigured ? (
          <div className="pt-2 border-t border-gray-200 space-y-2 text-xs font-mono">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-[#374151]">
              <div className="p-2.5 bg-[#F8F9FA] rounded-lg border border-gray-200">
                <span className="text-[10px] text-[#6B7280] block">Model</span>
                <span className="font-semibold text-[#111827]">{mlResult.modelName}</span>
                <span className="text-[10px] text-[#6B7280] block">v{mlResult.modelVersion}</span>
              </div>
              <div className="p-2.5 bg-[#F8F9FA] rounded-lg border border-gray-200">
                <span className="text-[10px] text-[#6B7280] block">Prediction</span>
                <span className="font-semibold text-[#111827] uppercase">{mlResult.predictedClass || 'inconclusive'}</span>
                <span className="text-[10px] text-[#6B7280] block">{mlResult.featureAvailability?.length ?? 0} features evaluated</span>
              </div>
              <div className="p-2.5 bg-[#F8F9FA] rounded-lg border border-gray-200">
                <span className="text-[10px] text-[#6B7280] block">Score &amp; Interpretation</span>
                <span className="font-semibold text-[#111827]">
                  {mlResult.decisionScore !== undefined ? mlResult.decisionScore.toFixed(3) : 'N/A'}
                </span>
                <span className="text-[10px] text-[#6B7280] block truncate" title={mlResult.scoreInterpretation}>
                  {mlResult.scoreInterpretation === 'svm_hyperplane_margin' ? 'SVM Margin (Distance)' : mlResult.scoreInterpretation || 'Raw Score'}
                </span>
              </div>
              <div className="p-2.5 bg-[#F8F9FA] rounded-lg border border-gray-200">
                <span className="text-[10px] text-[#6B7280] block">Calibration</span>
                <span className={`font-semibold ${mlResult.isCalibrated ? 'text-emerald-700' : 'text-amber-700'}`}>
                  {mlResult.isCalibrated ? 'Calibrated' : 'Uncalibrated'}
                </span>
                <span className="text-[10px] text-[#6B7280] block truncate">
                  {mlResult.calibrationMethod || 'None'}
                </span>
              </div>
            </div>

            {/* Version & Provenance Lock Ribbon */}
            <div className="p-2.5 bg-[#F9FAFB] rounded-lg border border-gray-200 flex flex-wrap items-center justify-between gap-y-1 text-[10px] text-[#6B7280]">
              <div className="flex items-center gap-3">
                <span>Snapshot: <strong className="text-[#111827]">{mlResult.configurationSnapshotId || 'snapshot-locked'}</strong></span>
                <span>Preproc: <strong className="text-[#111827]">v{mlResult.preprocessingVersion}</strong></span>
                <span>Schema: <strong className="text-[#111827]">v{mlResult.featureSchemaVersion || '1.0.0'}</strong></span>
              </div>
              <div>
                Timestamp: <span className="text-[#52525B]">{new Date(mlResult.predictionTimestamp).toLocaleTimeString()}</span>
              </div>
            </div>
          </div>
        ) : (
          <div className="pt-2 border-t border-gray-200 text-[11px] font-mono text-[#6B7280] flex items-center justify-between">
            <span>Active Model: <strong className="text-[#111827]">{mlResult.modelName}</strong> (v{mlResult.modelVersion})</span>
            <span className="text-[#6B7280]">Snapshot: {mlResult.configurationSnapshotId || 'baseline'}</span>
          </div>
        )}
      </div>

      {/* Step-by-Step Evidence Reasoning Chain */}
      <div className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <div className="flex items-center gap-2 text-xs font-semibold text-[#111827]">
          <Clock className="w-4 h-4 text-[#111827]" />
          <span>Step-by-Step Evidence Fusion Reasoning Chain</span>
        </div>
        <div className="space-y-1.5 font-mono text-xs text-[#52525B] bg-[#F8F9FA] p-3.5 rounded-xl border border-gray-200 overflow-x-auto">
          {overallAssessment.reasoningChain.map((step, idx) => (
            <div key={idx} className={step.startsWith('---') ? 'text-[#111827] font-semibold pt-1' : 'text-[#374151] pl-2'}>
              {step}
            </div>
          ))}
        </div>
      </div>

      {/* Methodology Limitations */}
      <div className="p-4 bg-[#F8F9FA] border border-gray-200 rounded-2xl space-y-2 text-xs text-[#6B7280]">
        <div className="font-semibold text-[#111827] flex items-center gap-2">
          <AlertCircle className="w-4 h-4 text-amber-600" />
          <span>Investigation Limitations &amp; Caveats</span>
        </div>
        <ul className="list-disc list-inside space-y-1 pl-1 text-[#6B7280]">
          {limitations.map((lim, idx) => (
            <li key={idx}>{lim}</li>
          ))}
        </ul>
      </div>
    </div>
  );
};
