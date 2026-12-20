import React from 'react';

const formatDate = (iso) => {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
};

const statusClass = (status) => {
  const key = String(status || '').toLowerCase();
  if (key === 'critical') return 'critical';
  if (key === 'high') return 'high';
  if (key === 'medium') return 'medium';
  if (key === 'low') return 'low';
  return 'safe';
};

const HistoryPage = ({ history, onClear }) => {
  return (
    <main className="dashboard-layout" style={{ maxWidth: '1200px', margin: '0 auto', width: '100%' }}>
      <section className="main-panel" style={{ gridColumn: '1 / -1' }}>
        <div className="glass-panel">
          <div className="history-head">
            <div>
              <h2 style={{ fontSize: '1.6rem', marginBottom: '6px' }}>Previous Analysis</h2>
              <p style={{ color: 'var(--text-secondary)' }}>
                Saved analysis snapshots from your local browser storage.
              </p>
            </div>
            <button className="btn-secondary" onClick={onClear} style={{ width: 'auto' }}>
              Clear History
            </button>
          </div>

          {history.length === 0 ? (
            <div className="history-empty">
              No previous analysis yet. Run an analysis from the Dashboard to store it here.
            </div>
          ) : (
            <div className="history-grid">
              {history.map((item, idx) => (
                <article key={item.id || idx} className="history-card" style={{ animationDelay: `${idx * 70}ms` }}>
                  <div className="history-card-top">
                    <h3>{item.filename}</h3>
                    <span className={`status-pill ${statusClass(item.overallStatus)}`}>
                      {item.overallStatus || 'Safe'}
                    </span>
                  </div>

                  <p className="history-meta">Analyzed: {formatDate(item.createdAt)}</p>
                  <p className="history-meta">Events processed: {item.itemsProcessed || 0}</p>

                  <div className="history-threats">
                    {(item.threats || []).length === 0 ? (
                      <p className="history-safe">No malicious activity was detected in this run.</p>
                    ) : (
                      (item.threats || []).slice(0, 4).map((t, i) => (
                        <div className="history-threat-row" key={i}>
                          <span>{t.threat_type}</span>
                          <span>{(Number(t.confidence || 0) * 100).toFixed(1)}%</span>
                        </div>
                      ))
                    )}
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      </section>
    </main>
  );
};

export default HistoryPage;
