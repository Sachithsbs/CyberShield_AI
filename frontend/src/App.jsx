import { useEffect, useMemo, useState } from 'react';
import Dashboard from './components/Dashboard';
import HistoryPage from './components/HistoryPage';

const STORAGE_KEY = 'cyber-shield-analysis-history';

function App() {
  const [page, setPage] = useState('dashboard');
  const [history, setHistory] = useState([]);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        setHistory(parsed);
      }
    } catch {
      // Ignore local storage parsing errors.
    }
  }, []);

  const pushHistory = (entry) => {
    setHistory((prev) => {
      const next = [entry, ...prev].slice(0, 50);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      return next;
    });
  };

  const clearHistory = () => {
    localStorage.removeItem(STORAGE_KEY);
    setHistory([]);
  };

  const pageLabel = useMemo(() => (page === 'dashboard' ? 'Live Analysis' : 'Analysis History'), [page]);

  return (
    <div className="app-container">
      <header className="header">
        <div className="header-brand">
          <h1>Cybersecurity Shield AI</h1>
          <p>{pageLabel}</p>
        </div>
        <nav className="top-nav">
          <button
            className={`nav-pill ${page === 'dashboard' ? 'active' : ''}`}
            onClick={() => setPage('dashboard')}
          >
            Dashboard
          </button>
          <button
            className={`nav-pill ${page === 'history' ? 'active' : ''}`}
            onClick={() => setPage('history')}
          >
            Previous Analysis
          </button>
        </nav>
      </header>

      {page === 'dashboard' ? (
        <Dashboard onAnalysisSaved={pushHistory} />
      ) : (
        <HistoryPage history={history} onClear={clearHistory} />
      )}
    </div>
  )
}

export default App
