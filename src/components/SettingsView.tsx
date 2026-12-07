import React, { useState, useEffect } from 'react';
import { 
  Settings, 
  Cpu, 
  Trash2, 
  Check, 
  AlertCircle,
  Server,
  RefreshCw
} from 'lucide-react';

interface SettingsViewProps {
  onClearSession: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({ onClearSession }) => {
  const [healthData, setHealthData] = useState<any>(null);
  const [modelEntries, setModelEntries] = useState<any[]>([]);
  const [activeModelId, setActiveModelId] = useState<string>('unconfigured-baseline');
  const [isUpdatingModel, setIsUpdatingModel] = useState(false);
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Remote connector configuration state
  const [remoteEndpointUrl, setRemoteEndpointUrl] = useState('');
  const [remoteAuthToken, setRemoteAuthToken] = useState('');
  const [remoteTimeoutMs, setRemoteTimeoutMs] = useState(5000);
  const [allowLocalhost, setAllowLocalhost] = useState(true);
  const [isConfiguringRemote, setIsConfiguringRemote] = useState(false);

  const fetchHealthAndModels = async () => {
    try {
      const [healthRes, modelsRes, remoteRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/models'),
        fetch('/api/models/remote')
      ]);

      if (healthRes.ok) {
        const health = await healthRes.json();
        setHealthData(health);
      }
      if (modelsRes.ok) {
        const models = await modelsRes.json();
        setModelEntries(models.models || []);
        setActiveModelId(models.active || 'unconfigured-baseline');
      }
      if (remoteRes.ok) {
        const remoteConf = await remoteRes.json();
        setRemoteEndpointUrl(remoteConf.endpointUrl || '');
        setRemoteTimeoutMs(remoteConf.timeoutMs || 5000);
        setAllowLocalhost(remoteConf.allowLocalhost !== false);
      }
    } catch (err) {
      console.error('Failed to load settings:', err);
    }
  };

  useEffect(() => {
    fetchHealthAndModels();
  }, []);

  const handleSelectModel = async (modelId: string) => {
    setIsUpdatingModel(true);
    setFeedbackMsg(null);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/models/select', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ modelId })
      });
      if (res.ok) {
        setActiveModelId(modelId);
        setFeedbackMsg(`Active ML inference adapter switched to '${modelId}'. Note: Analysis version snapshots lock at start of each run.`);
        setTimeout(() => setFeedbackMsg(null), 4000);
        await fetchHealthAndModels();
      } else {
        const errJson = await res.json();
        setErrorMsg(errJson.error || 'Failed to switch active model.');
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Error updating active model.');
    } finally {
      setIsUpdatingModel(false);
    }
  };

  const handleSaveRemoteConfig = async () => {
    setIsConfiguringRemote(true);
    setFeedbackMsg(null);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/models/remote/configure', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          endpointUrl: remoteEndpointUrl.trim(),
          authToken: remoteAuthToken.trim() || undefined,
          timeoutMs: remoteTimeoutMs,
          allowLocalhost
        })
      });
      const data = await res.json();
      if (res.ok) {
        setFeedbackMsg('Remote model-serving connector destination validated and updated.');
        setTimeout(() => setFeedbackMsg(null), 4000);
        await fetchHealthAndModels();
      } else {
        setErrorMsg(data.error || 'Failed to update remote endpoint configuration.');
      }
    } catch (err: any) {
      setErrorMsg(err.message || 'Error updating remote configuration.');
    } finally {
      setIsConfiguringRemote(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto py-8 px-6 space-y-6">
      <div className="border-b border-gray-200 pb-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-[#111827] flex items-center gap-2">
            <Settings className="w-5 h-5 text-[#111827]" />
            <span>Model Registry &amp; System Configuration</span>
          </h1>
          <p className="text-xs text-[#6B7280] mt-1">
            Provider-independent model adapter management, runtime model switching, SSRF protection, and privacy boundaries.
          </p>
        </div>

        <button
          onClick={fetchHealthAndModels}
          className="px-4 py-1.5 text-xs font-medium text-[#111827] hover:bg-gray-100 bg-white rounded-full border border-gray-200 transition-colors flex items-center gap-1.5 self-start shadow-2xs"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Refresh Status</span>
        </button>
      </div>

      {feedbackMsg && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-xl text-xs text-emerald-800 flex items-center gap-2">
          <Check className="w-4 h-4 shrink-0 text-emerald-600" />
          <span>{feedbackMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 bg-rose-50 border border-rose-200 rounded-xl text-xs text-rose-700 flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-600" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* 1. Model Registry & Selection (Requirements 1, 4, 6) */}
      <div className="p-5 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-[#111827]" />
            <h3 className="text-xs font-semibold text-[#111827]">
              Provider-Independent Model Registry (6 Registered Entries)
            </h3>
          </div>
          <span className="text-[11px] font-mono text-[#6B7280]">
            Active: <strong className="text-[#111827]">{activeModelId}</strong>
          </span>
        </div>

        <p className="text-xs text-[#6B7280] leading-relaxed">
          Switch the active model for all future analysis runs. Under <strong className="text-[#111827]">Requirement 4</strong>, every ongoing analysis locks an immutable version snapshot of its active model at invocation time; changing selection here will not alter already completed or running investigations.
        </p>

        <div className="space-y-2.5 pt-1">
          {modelEntries.map((entry) => {
            const isSelected = activeModelId === entry.id;
            const health = entry.health || entry.status || {};
            const isHealthy = health.isHealthy ?? health.healthy ?? true;
            const isAvailable = health.isAvailable ?? health.available ?? false;
            const isExpValidated = health.isExperimentallyValidated ?? false;
            const classificationStr = (entry.classification || entry.classificationType || 'research_model').replace(/_/g, ' ');

            return (
              <div
                key={entry.id}
                onClick={() => handleSelectModel(entry.id)}
                className={`p-3.5 rounded-xl border cursor-pointer transition-colors flex flex-col md:flex-row md:items-center justify-between gap-3 ${
                  isSelected
                    ? 'border-[#111827] bg-[#F8F9FA] ring-1 ring-[#111827]/10'
                    : 'border-gray-200 hover:border-gray-300 bg-white'
                }`}
              >
                <div className="space-y-1">
                  <div className="text-xs font-semibold text-[#111827] flex flex-wrap items-center gap-2">
                    <span>{entry.name}</span>
                    <span className="text-[10px] font-mono text-[#52525B] bg-[#F3F4F6] px-1.5 py-0.5 rounded border border-gray-200">
                      v{entry.version}
                    </span>
                    <span className="text-[10px] font-mono text-[#52525B] bg-[#F9FAFB] px-1.5 py-0.5 rounded border border-gray-200">
                      prep: {entry.preprocessingVersion}
                    </span>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-700 bg-slate-100 border border-slate-200 px-1.5 py-0.5 rounded">
                      {classificationStr}
                    </span>
                  </div>

                  {/* Discrete Status Flags (Requirement 6) */}
                  <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono">
                    <span className={isHealthy ? 'text-emerald-700' : 'text-rose-700'}>
                      ● {isHealthy ? 'Healthy' : 'Unhealthy'}
                    </span>
                    <span className="text-gray-300">·</span>
                    <span className={isAvailable ? 'text-emerald-700' : 'text-[#6B7280]'}>
                      {isAvailable ? 'Available' : 'Unavailable'}
                    </span>
                    <span className="text-gray-300">·</span>
                    <span className={isExpValidated ? 'text-emerald-700' : 'text-amber-700'}>
                      {isExpValidated ? 'Experimentally Validated' : 'Not Experimentally Validated (Research Baseline)'}
                    </span>
                  </div>

                  {(health.statusMessage || health.healthMessage) && (
                    <div className="text-[11px] text-[#6B7280] font-sans">
                      {health.statusMessage || health.healthMessage}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  <div className={`w-4 h-4 rounded-full border flex items-center justify-center ${
                    isSelected ? 'border-[#111827] bg-[#111827]' : 'border-gray-300 bg-white'
                  }`}>
                    {isSelected && <span className="w-1.5 h-1.5 rounded-full bg-white" />}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* 2. Remote Model-Serving Connector Configuration (Requirement 5) */}
      <div className="p-5 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-[#111827]" />
            <h3 className="text-xs font-semibold text-[#111827]">
              Remote HTTP Model-Serving Connector Settings
            </h3>
          </div>
          <span className="text-[10px] font-mono text-[#111827] border border-gray-200 bg-[#F3F4F6] px-2.5 py-0.5 rounded-full">
            SSRF Hardened
          </span>
        </div>

        <p className="text-xs text-[#6B7280] leading-relaxed">
          Configure an external Python FastAPI, TorchServe, or Triton inference service. Security policies enforce HTTPS for external endpoints, block cloud instance metadata (169.254.169.254), apply a 5000ms timeout, and enforce zero silent fallback on error.
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div className="sm:col-span-2 space-y-1">
            <label className="text-[#374151] font-mono text-xs">
              Inference Endpoint URL:
            </label>
            <input
              type="text"
              value={remoteEndpointUrl}
              onChange={(e) => setRemoteEndpointUrl(e.target.value)}
              placeholder="e.g. http://localhost:8000/predict or https://inference.internal.org/predict"
              className="w-full p-2.5 bg-white border border-gray-300 rounded-lg text-xs font-mono text-[#111827] placeholder:text-gray-400 focus:outline-none focus:border-[#111827]"
            />
          </div>

          <div className="space-y-1">
            <label className="text-[#374151] font-mono text-xs">
              Bearer Authorization Token (Optional):
            </label>
            <input
              type="password"
              value={remoteAuthToken}
              onChange={(e) => setRemoteAuthToken(e.target.value)}
              placeholder="••••••••••••"
              className="w-full p-2.5 bg-white border border-gray-300 rounded-lg text-xs font-mono text-[#111827] placeholder:text-gray-400 focus:outline-none focus:border-[#111827]"
            />
          </div>

          <div className="space-y-1">
            <label className="text-[#374151] font-mono text-xs">
              Request Timeout (ms):
            </label>
            <input
              type="number"
              value={remoteTimeoutMs}
              onChange={(e) => setRemoteTimeoutMs(parseInt(e.target.value, 10) || 5000)}
              min={1000}
              max={30000}
              className="w-full p-2.5 bg-white border border-gray-300 rounded-lg text-xs font-mono text-[#111827] focus:outline-none focus:border-[#111827]"
            />
          </div>

          <div className="sm:col-span-2 flex items-center gap-2 pt-1">
            <input
              type="checkbox"
              id="allowLocalhost"
              checked={allowLocalhost}
              onChange={(e) => setAllowLocalhost(e.target.checked)}
              className="rounded bg-white border-gray-300 text-[#111827] focus:ring-0"
            />
            <label htmlFor="allowLocalhost" className="text-xs text-[#52525B] font-mono">
              Allow Localhost &amp; Loopback (for local development microservices on 127.0.0.1)
            </label>
          </div>
        </div>

        <div className="flex justify-end pt-2">
          <button
            onClick={handleSaveRemoteConfig}
            disabled={isConfiguringRemote}
            className="px-5 py-2 text-xs font-semibold text-white bg-[#111827] hover:bg-[#1F2937] disabled:opacity-50 rounded-full transition-colors"
          >
            {isConfiguringRemote ? 'Validating Destination...' : 'Save & Validate Remote Endpoint'}
          </button>
        </div>
      </div>

      {/* 3. Session Evidence Purge */}
      <div className="p-5 bg-white border border-gray-200 rounded-2xl shadow-2xs space-y-3">
        <h3 className="text-xs font-semibold text-[#111827] flex items-center gap-2">
          <Trash2 className="w-4 h-4 text-rose-600" />
          <span>Session Evidence Purge &amp; Data Hygiene</span>
        </h3>

        <p className="text-xs text-[#6B7280]">
          Immediately expunge all in-memory investigation analyses, extracted URLs, forensic findings, and correlation graphs from the server process.
        </p>

        <button
          onClick={onClearSession}
          className="px-4 py-2 text-xs font-medium text-rose-700 hover:text-rose-800 bg-rose-50 hover:bg-rose-100 border border-rose-200 rounded-full transition-colors flex items-center gap-2"
        >
          <Trash2 className="w-4 h-4" />
          <span>Wipe All In-Memory Session Data</span>
        </button>
      </div>
    </div>
  );
};
