import React, { useState, useEffect } from 'react';
import { ParticleBackground } from './components/ParticleBackground';
import { Navbar } from './components/Navbar';
import { DashboardView } from './components/DashboardView';
import { IngestionView } from './components/IngestionView';
import { InvestigationWorkspace } from './components/InvestigationWorkspace';
import { GlobalCorrelationView } from './components/GlobalCorrelationView';
import { TestRunnerView } from './components/TestRunnerView';
import { SettingsView } from './components/SettingsView';
import { ReportModal } from './components/ReportModal';
import { EmailAnalysis, SessionMetrics } from './types/forensics';
import { Loader2 } from 'lucide-react';

export default function App() {
  const [currentTab, setCurrentTab] = useState<string>('dashboard');
  const [analyses, setAnalyses] = useState<any[]>([]);
  const [selectedAnalysis, setSelectedAnalysis] = useState<EmailAnalysis | null>(null);
  const [fixtures, setFixtures] = useState<any[]>([]);
  const [metrics, setMetrics] = useState<SessionMetrics>({
    totalAnalyzed: 0,
    phishingCount: 0,
    suspiciousCount: 0,
    legitimateCount: 0,
    inconclusiveCount: 0,
    authenticationWarningsCount: 0,
    suspiciousRoutingCount: 0
  });
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [reportModalOpen, setReportModalOpen] = useState<boolean>(false);

  const fetchSessionData = async () => {
    try {
      const [analysesRes, healthRes, fixturesRes] = await Promise.all([
        fetch('/api/analyses'),
        fetch('/api/health'),
        fetch('/api/fixtures')
      ]);

      if (analysesRes.ok) {
        const analysesData = await analysesRes.json();
        setAnalyses(analysesData);
      }
      if (healthRes.ok) {
        const healthData = await healthRes.json();
        if (healthData.sessionMetrics) {
          setMetrics(healthData.sessionMetrics);
        }
      }
      if (fixturesRes.ok) {
        const fixturesData = await fixturesRes.json();
        setFixtures(fixturesData);
      }
    } catch (err) {
      console.error('Failed to fetch session data:', err);
    }
  };

  useEffect(() => {
    fetchSessionData();
  }, []);

  const handleSelectAnalysis = async (id: string) => {
    setIsLoading(true);
    try {
      const res = await fetch(`/api/analyses/${id}`);
      if (res.ok) {
        const data: EmailAnalysis = await res.json();
        setSelectedAnalysis(data);
        setCurrentTab('workspace');
      }
    } catch (err) {
      console.error('Failed to load analysis:', err);
    } finally {
      setIsLoading(false);
    }
  };

  const handleAnalyzeRaw = async (content: string, filename?: string, isFile = false) => {
    setIsLoading(true);
    try {
      let res: Response;
      if (isFile) {
        res = await fetch('/api/analyze/upload', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ fileContent: content, filename })
        });
      } else {
        res = await fetch('/api/analyze/paste', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ content, sourceName: filename })
        });
      }

      if (!res.ok) {
        const errJson = await res.json();
        throw new Error(errJson.error || 'Pipeline execution failed.');
      }

      const newAnalysis: EmailAnalysis = await res.json();
      setSelectedAnalysis(newAnalysis);
      setCurrentTab('workspace');
      await fetchSessionData();
    } catch (err: any) {
      alert(`Forensic analysis error: ${err.message}`);
    } finally {
      setIsLoading(false);
    }
  };

  const handleLoadFixture = async (fixtureId: string) => {
    setIsLoading(true);
    try {
      const res = await fetch('/api/analyze/sample', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ fixtureId })
      });

      if (!res.ok) {
        throw new Error('Failed to load synthetic fixture.');
      }

      const newAnalysis: EmailAnalysis = await res.json();
      setSelectedAnalysis(newAnalysis);
      setCurrentTab('workspace');
      await fetchSessionData();
    } catch (err: any) {
      alert(`Error loading fixture: ${err.message}`);
    } finally {
      setIsLoading(false);
    }
  };

  const handleClearSession = async () => {
    if (!confirm('Are you sure you want to wipe all in-memory session analyses?')) {
      return;
    }
    try {
      await fetch('/api/analyses', { method: 'DELETE' });
      setSelectedAnalysis(null);
      setCurrentTab('dashboard');
      await fetchSessionData();
    } catch (err) {
      console.error('Failed to clear session:', err);
    }
  };

  return (
    <div className="min-h-screen text-[#111827] flex flex-col font-sans selection:bg-gray-200 selection:text-gray-900" style={{ background: '#FFFFFF' }}>
      <ParticleBackground />
      <Navbar
        currentTab={currentTab}
        onSelectTab={(tab) => {
          if (tab === 'workspace' && !selectedAnalysis && analyses.length > 0) {
            handleSelectAnalysis(analyses[0].analysisId);
          } else {
            setCurrentTab(tab);
          }
        }}
        analysesCount={analyses.length}
        onClearSession={handleClearSession}
        onNewAnalysis={() => setCurrentTab('ingestion')}
      />

      <main className="flex-1 pt-[60px]">
        {currentTab === 'dashboard' && (
          <DashboardView
            metrics={metrics}
            analyses={analyses}
            onSelectAnalysis={handleSelectAnalysis}
            onNavigate={(tab) => setCurrentTab(tab)}
            onLoadSample={handleLoadFixture}
          />
        )}

        {currentTab === 'ingestion' && (
          <IngestionView
            onAnalyzeRaw={handleAnalyzeRaw}
            onLoadFixture={handleLoadFixture}
            fixtures={fixtures}
            isLoading={isLoading}
          />
        )}

        {currentTab === 'workspace' && (
          selectedAnalysis ? (
            <InvestigationWorkspace
              analysis={selectedAnalysis}
              onUpdateAnalysis={(updated) => {
                setSelectedAnalysis(updated);
                fetchSessionData();
              }}
              onBackToDashboard={() => setCurrentTab('dashboard')}
              onOpenReportModal={() => setReportModalOpen(true)}
            />
          ) : (
            <div className="max-w-xl mx-auto py-16 px-6 text-center space-y-4">
              <h2 className="text-lg font-bold text-[#111827]">
                No Email Selected for Investigation
              </h2>
              <p className="text-xs text-[#6B7280]">
                Choose an email from your dashboard history or ingest a new RFC email file to open the forensic workspace.
              </p>
              <div className="flex justify-center gap-3 pt-2">
                <button
                  onClick={() => setCurrentTab('dashboard')}
                  className="px-4 py-2 text-xs font-medium text-[#111827] bg-white hover:bg-[#F8F9FA] rounded-full border border-[#E5E7EB] transition-colors"
                >
                  Go to Dashboard
                </button>
                <button
                  onClick={() => setCurrentTab('ingestion')}
                  className="px-4 py-2 text-xs font-medium text-white bg-[#111827] hover:bg-[#1F2937] rounded-full transition-colors"
                >
                  Ingest Email
                </button>
              </div>
            </div>
          )
        )}

        {currentTab === 'correlation' && (
          <GlobalCorrelationView />
        )}

        {currentTab === 'tests' && (
          <TestRunnerView />
        )}

        {currentTab === 'settings' && (
          <SettingsView onClearSession={handleClearSession} />
        )}
      </main>

      {/* Global Printable Report Modal */}
      {reportModalOpen && selectedAnalysis && (
        <ReportModal
          analysis={selectedAnalysis}
          onClose={() => setReportModalOpen(false)}
        />
      )}
    </div>
  );
}
