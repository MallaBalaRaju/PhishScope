import React, { useState } from 'react';
import { 
  CheckCircle2, 
  XCircle, 
  Play, 
  Loader2, 
  Terminal, 
  AlertCircle
} from 'lucide-react';
import { TestSuiteSummary } from '../../tests/run_tests';

export const TestRunnerView: React.FC = () => {
  const [isRunning, setIsRunning] = useState(false);
  const [suite, setSuite] = useState<TestSuiteSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleRunTests = async () => {
    setIsRunning(true);
    setError(null);
    try {
      const res = await fetch('/api/test/run', { method: 'POST' });
      if (!res.ok) {
        throw new Error('Test execution endpoint failed.');
      }
      const data: TestSuiteSummary = await res.json();
      setSuite(data);
    } catch (err: any) {
      setError(err.message || 'Error running test suite.');
    } finally {
      setIsRunning(false);
    }
  };

  return (
    <div className="max-w-5xl mx-auto py-8 px-6 space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-gray-200 pb-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-[#111827] flex items-center gap-2">
            <Terminal className="w-5 h-5 text-[#111827]" />
            <span>Automated Forensic Verification Test Suite</span>
          </h1>
          <p className="text-xs text-[#6B7280] mt-1">
            Real automated unit and integration tests executing in-process against RFC email parsing, routing algorithms, auth checks, and privacy cleanup.
          </p>
        </div>

        <button
          onClick={handleRunTests}
          disabled={isRunning}
          className="px-5 py-2 text-xs font-semibold text-white bg-[#111827] hover:bg-[#1F2937] disabled:opacity-50 rounded-full transition-colors flex items-center gap-2 whitespace-nowrap shrink-0 shadow-2xs font-sans"
        >
          {isRunning ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Executing Tests...</span>
            </>
          ) : (
            <>
              <Play className="w-4 h-4 fill-white" />
              <span>Run Automated Test Suite</span>
            </>
          )}
        </button>
      </div>

      {/* Synthetic Benchmark Integrity Notice */}
      <div className="p-4 bg-[#F8F9FA] border border-gray-200 rounded-xl flex items-start gap-3">
        <AlertCircle className="w-5 h-5 text-[#111827] shrink-0 mt-0.5" />
        <div className="text-xs text-[#52525B] space-y-1">
          <div className="font-semibold text-[#111827]">
            Testing Integrity Disclaimer (Section 20 Compliance)
          </div>
          <p className="text-[#6B7280] leading-relaxed">
            All test fixtures in this suite are synthetic, standardized test cases designed for software regression testing, boundary condition verification, and parser validation. They are <strong className="text-[#111827]">not</strong> claimed as statistical proof of real-world operational detection performance.
          </p>
        </div>
      </div>

      {error && (
        <div className="p-3.5 bg-rose-50 border border-rose-200 rounded-xl text-xs text-rose-700 flex items-center gap-2">
          <XCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Summary Stats Banner when Suite has run */}
      {suite && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="p-4 bg-white border border-gray-200 rounded-xl shadow-2xs">
            <div className="text-xs text-[#6B7280]">Total Tests</div>
            <div className="text-xl font-bold font-mono text-[#111827] mt-1">{suite.total}</div>
          </div>
          <div className="p-4 bg-white border border-gray-200 rounded-xl shadow-2xs">
            <div className="text-xs text-emerald-700">Passed</div>
            <div className="text-xl font-bold font-mono text-emerald-700 mt-1">{suite.passed}</div>
          </div>
          <div className="p-4 bg-white border border-gray-200 rounded-xl shadow-2xs">
            <div className="text-xs text-rose-700">Failed</div>
            <div className="text-xl font-bold font-mono text-rose-700 mt-1">{suite.failed}</div>
          </div>
          <div className="p-4 bg-white border border-gray-200 rounded-xl shadow-2xs">
            <div className="text-xs text-[#6B7280]">Execution Time</div>
            <div className="text-xl font-bold font-mono text-[#111827] mt-1">{suite.durationMs}ms</div>
          </div>
        </div>
      )}

      {/* Test Results Table */}
      {suite ? (
        <div className="border border-gray-200 rounded-xl overflow-hidden bg-white shadow-2xs">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#F9FAFB] text-[#6B7280] border-b border-gray-200 font-mono">
              <tr>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Test Identifier</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Test Name &amp; Assertion</th>
                <th className="py-2.5 px-3 text-right">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200 font-mono">
              {suite.results.map((r) => (
                <tr key={r.id} className={r.passed ? '' : 'bg-rose-50/70'}>
                  <td className="py-2.5 px-3">
                    {r.passed ? (
                      <span className="flex items-center gap-1.5 text-emerald-700 font-bold text-[11px]">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>PASS</span>
                      </span>
                    ) : (
                      <span className="flex items-center gap-1.5 text-rose-700 font-bold text-[11px]">
                        <XCircle className="w-3.5 h-3.5" />
                        <span>FAIL</span>
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 font-semibold text-[#111827]">
                    {r.id}
                  </td>
                  <td className="py-2.5 px-3 text-[#6B7280]">
                    {r.category}
                  </td>
                  <td className="py-2.5 px-3 font-sans text-[#111827]">
                    <div>{r.name}</div>
                    {r.details && (
                      <div className="text-rose-700 text-[11px] font-mono mt-0.5">
                        {r.details}
                      </div>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-right text-[#6B7280] tabular-nums">
                    {r.durationMs}ms
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="p-12 border border-dashed border-gray-300 rounded-2xl text-center bg-[#F9FAFB] space-y-3">
          <Terminal className="w-8 h-8 text-gray-400 mx-auto" />
          <div className="text-xs font-semibold text-[#111827]">
            Automated Tests Ready for Execution
          </div>
          <p className="text-xs text-[#6B7280] max-w-md mx-auto">
            Click "Run Automated Test Suite" above to verify all 14 RFC parsing, routing anomaly, IP classification, auth verification, and privacy purge tests.
          </p>
        </div>
      )}
    </div>
  );
};
