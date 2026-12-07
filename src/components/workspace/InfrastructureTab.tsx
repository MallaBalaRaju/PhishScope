import React from 'react';
import { 
  AlertCircle,
  Database
} from 'lucide-react';
import { EmailAnalysis, InfrastructureObservation } from '../../types/forensics';

interface InfrastructureTabProps {
  analysis: EmailAnalysis;
}

export const InfrastructureTab: React.FC<InfrastructureTabProps> = ({ analysis }) => {
  const { infrastructureFindings } = analysis;

  const getStatusBadge = (status: string) => {
    switch (status) {
      case 'available':
        return (
          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-emerald-200 bg-emerald-50 text-emerald-700">
            Available
          </span>
        );
      case 'internal_ip_skipped':
        return (
          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-blue-200 bg-blue-50 text-blue-700">
            Internal RFC 1918 Skipped
          </span>
        );
      case 'provider_unconfigured':
        return (
          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-gray-200 bg-[#F3F4F6] text-[#52525B]">
            Provider Unconfigured
          </span>
        );
      default:
        return (
          <span className="text-[10px] font-mono px-2.5 py-0.5 rounded-full border border-amber-200 bg-amber-50 text-amber-700">
            {status}
          </span>
        );
    }
  };

  return (
    <div className="space-y-6">
      {/* Safeguards Notice */}
      <div className="p-4 bg-[#F8F9FA] border border-gray-200 rounded-2xl flex items-start gap-3">
        <AlertCircle className="w-5 h-5 text-[#111827] shrink-0 mt-0.5" />
        <div className="text-xs text-[#52525B] space-y-1">
          <div className="font-semibold text-[#111827]">
            Infrastructure Attribution &amp; Geolocation Constraints
          </div>
          <p className="text-[#6B7280] leading-relaxed">
            Forensic principle: IP address geolocation identifies the data center or hosting provider boundary where the mail relay resides. It does <strong className="text-[#111827]">not</strong> identify the physical location of the human adversary. Attackers routinely route phishing through commercial cloud platforms, VPNs, bulletproof relays, and compromised proxy nodes.
          </p>
        </div>
      </div>

      {/* Observations List */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold text-[#111827] flex items-center gap-2">
            <Database className="w-4 h-4 text-[#111827]" />
            <span>Infrastructure Intelligence &amp; DNS Records ({infrastructureFindings.length})</span>
          </h3>
          <span className="text-xs font-mono text-[#6B7280]">
            Zero Leaked Content · Safe Resolvers
          </span>
        </div>

        {infrastructureFindings.length === 0 ? (
          <div className="text-xs text-[#6B7280] italic p-4 bg-[#F8F9FA] rounded-xl border border-gray-200">
            No infrastructure queries were recorded for this analysis.
          </div>
        ) : (
          <div className="space-y-3">
            {infrastructureFindings.map((obs: InfrastructureObservation, idx: number) => (
              <div key={idx} className="p-4 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-2.5">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 font-mono">
                    <span className="text-xs font-bold text-[#111827]">
                      {obs.entityType.toUpperCase()}: {obs.entity}
                    </span>
                    <span className="text-xs text-gray-300">·</span>
                    <span className="text-xs text-[#6B7280] font-sans">
                      Provider: {obs.provider}
                    </span>
                  </div>
                  {getStatusBadge(obs.status)}
                </div>

                <div className="p-3 bg-[#F8F9FA] rounded-xl border border-gray-200 font-mono text-xs text-[#374151] overflow-x-auto">
                  <pre className="text-[11px] leading-relaxed">
                    {JSON.stringify(obs.observation, null, 2)}
                  </pre>
                </div>

                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1 text-[11px] text-[#6B7280]">
                  <div>
                    <span className="text-[#52525B] font-medium">Source:</span> {obs.sourceReference}
                  </div>
                  <div>
                    <span className="text-[#52525B] font-medium">Limitations:</span> {obs.reliabilityLimitations}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
