import React, { useEffect, useState, useRef } from 'react';
import ModelReport from './ModelReport';

const ShieldIllustration = ({ className, label }) => (
  <svg
    className={className}
    viewBox="0 0 560 420"
    xmlns="http://www.w3.org/2000/svg"
    role="img"
    aria-label={label}
  >
    <defs>
      <linearGradient id="panelBg" x1="0" y1="0" x2="560" y2="420" gradientUnits="userSpaceOnUse">
        <stop offset="0" stopColor="#0B2E34" />
        <stop offset="1" stopColor="#12484F" />
      </linearGradient>
      <linearGradient id="mainShield" x1="176" y1="74" x2="384" y2="328" gradientUnits="userSpaceOnUse">
        <stop offset="0" stopColor="#47D9C7" />
        <stop offset="1" stopColor="#1EAE9D" />
      </linearGradient>
      <linearGradient id="shieldPulse" x1="280" y1="116" x2="280" y2="304" gradientUnits="userSpaceOnUse">
        <stop offset="0" stopColor="#89F5E6" stopOpacity="0.9" />
        <stop offset="1" stopColor="#89F5E6" stopOpacity="0.1" />
      </linearGradient>
    </defs>

    <rect x="12" y="12" width="536" height="396" rx="28" fill="url(#panelBg)" stroke="#2A6E72" strokeOpacity="0.6" />

    <circle cx="110" cy="102" r="6" fill="#61E7D7" fillOpacity="0.6" />
    <circle cx="456" cy="80" r="8" fill="#61E7D7" fillOpacity="0.5" />
    <circle cx="478" cy="318" r="10" fill="#61E7D7" fillOpacity="0.35" />
    <circle cx="94" cy="320" r="7" fill="#61E7D7" fillOpacity="0.5" />

    <path d="M280 62L389 106V188C389 255 344 317 280 348C216 317 171 255 171 188V106L280 62Z" fill="url(#mainShield)" stroke="#9FFDEF" strokeOpacity="0.55" strokeWidth="3" />
    <path d="M280 103L350 132V186C350 233 321 276 280 302C239 276 210 233 210 186V132L280 103Z" fill="#0E3035" stroke="#6EF0DE" strokeOpacity="0.5" />
    <path d="M244 206L268 230L318 178" stroke="url(#shieldPulse)" strokeWidth="12" strokeLinecap="round" strokeLinejoin="round" />

    <path d="M76 170C120 170 130 154 164 154" stroke="#66EAD9" strokeOpacity="0.35" strokeWidth="3" strokeLinecap="round" />
    <path d="M396 262C434 262 458 282 502 282" stroke="#66EAD9" strokeOpacity="0.35" strokeWidth="3" strokeLinecap="round" />
  </svg>
);

const Dashboard = ({ onAnalysisSaved }) => {
  const [file, setFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [isConverting, setIsConverting] = useState(false);
  const [report, setReport] = useState(null);
  const [conversionResult, setConversionResult] = useState(null);
  const [modelReport, setModelReport] = useState(null);
  
  const fileInputRef = useRef(null);

  useEffect(() => {
    const loadReport = async () => {
      try {
        const response = await fetch('http://127.0.0.1:8888/model-report');
        if (!response.ok) {
          return;
        }
        const data = await response.json();
        setModelReport(data);
      } catch (error) {
        console.error('Failed to load model report:', error);
      }
    };

    loadReport();
  }, []);

  const handleDragOver = (e) => {
    e.preventDefault();
  };

  const handleDrop = (e) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setFile(e.dataTransfer.files[0]);
    }
  };

  const handleUpload = async () => {
    if (!file) return;
    
    setIsUploading(true);
    const formData = new FormData();
    formData.append('file', file);

    try {
      const response = await fetch('http://127.0.0.1:8888/upload-log', {
        method: 'POST',
        body: formData,
      });
      
      const data = await response.json();
      
      if (data.error) {
          alert(data.error);
          return;
      }
      
      // Summarize finding for non-techie
      let highestSeverity = "Safe";
      let uniqueThreats = [];
      let routineEvents = [];
      
      if (data.alerts && data.alerts.length > 0) {
        const threats = new Map();
        const routines = new Map();
        data.alerts.forEach(alert => {
           const severity = String(alert.severity || '').toLowerCase();

           if (severity === 'safe' || alert.threat_type === 'Normal Local Logon') {
             if (!routines.has(alert.threat_type)) {
               routines.set(alert.threat_type, alert);
             }
             return;
           }

           if (!threats.has(alert.threat_type)) {
               threats.set(alert.threat_type, alert);
           }

           if (severity === "critical") highestSeverity = "Critical";
           else if (severity === "high" && highestSeverity !== "Critical") highestSeverity = "High";
           else if (severity === "medium" && highestSeverity === "Safe") highestSeverity = "Medium";
           else if (severity === "low" && highestSeverity === "Safe") highestSeverity = "Low";
        });
        uniqueThreats = Array.from(threats.values());
        routineEvents = Array.from(routines.values());
      }

      if (uniqueThreats.length === 0) {
        highestSeverity = "Safe";
      }
      
      setReport({
         filename: file.name,
         itemsProcessed: data.features_extracted,
         overallStatus: highestSeverity,
         threats: uniqueThreats,
         routines: routineEvents
      });

      if (onAnalysisSaved) {
        onAnalysisSaved({
          id: Date.now(),
          createdAt: new Date().toISOString(),
          filename: file.name,
          itemsProcessed: data.features_extracted,
          overallStatus: highestSeverity,
          threats: uniqueThreats,
          routines: routineEvents,
        });
      }
      
    } catch (error) {
      console.error('Error uploading log:', error);
      alert('Failed to connect to backend engine.');
    } finally {
      setIsUploading(false);
      setFile(null);
    }
  };

  const downloadGeneratedXml = async (generatedFile) => {
    const url = `http://127.0.0.1:8888/download-generated-xml?filename=${encodeURIComponent(generatedFile)}`;
    const response = await fetch(url);
    const blob = await response.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = generatedFile;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(link.href);
  };

  const getThreatDisplayLabel = (threat) => {
    const threatName = String(threat?.threat_type || '').trim();
    const severity = String(threat?.severity || '').toLowerCase();

    if (severity === 'safe' || threatName === 'Normal Local Logon') {
      return 'Routine Login Event';
    }

    return `${threatName || 'Security'} Attack`;
  };

  const handleConvertOnly = async () => {
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.evtx')) {
      alert('Please select a .evtx file for conversion.');
      return;
    }

    setIsConverting(true);
    setConversionResult(null);

    const formData = new FormData();
    formData.append('file', file);

    try {
      let response = await fetch('http://127.0.0.1:8888/convert-evtx', {
        method: 'POST',
        body: formData,
      });

      let data = await response.json();

      // Backward-compatible fallback for older backend instances without /convert-evtx.
      if (response.status === 404) {
        const fallbackFormData = new FormData();
        fallbackFormData.append('file', file);
        response = await fetch('http://127.0.0.1:8888/upload-log', {
          method: 'POST',
          body: fallbackFormData,
        });
        data = await response.json();
      }

      if (!response.ok) {
        const msg = data.error || data.detail || 'Convert endpoint failed on backend.';
        alert(msg);
        return;
      }

      if (data.error) {
        alert(data.error);
        return;
      }

      if (!data.generated_xml_file || !data.generated_xml_path) {
        alert('Conversion was not completed on backend. Please restart backend from this project and try again.');
        return;
      }

      setConversionResult({
        sourceFile: data.source_file,
        generatedFile: data.generated_xml_file,
        generatedPath: data.generated_xml_path,
      });
      try {
        await downloadGeneratedXml(data.generated_xml_file);
      } catch (downloadErr) {
        console.error('Auto-download failed:', downloadErr);
      }
      alert(`Converted successfully: ${data.generated_xml_file}`);
    } catch (error) {
      console.error('Error converting EVTX:', error);
      alert('Failed to connect to backend engine.');
    } finally {
      setIsConverting(false);
    }
  };

  return (
    <>
      <ModelReport report={modelReport} />
      <main className="dashboard-layout" style={{ maxWidth: '1200px', margin: '0 auto', width: '100%' }}>
        <aside className="left-panel">
          <div className="glass-panel" style={{ height: '100%' }}>
            <h2 style={{ marginBottom: '16px', fontSize: '1.2rem' }}>Upload System Log</h2>
            <p style={{ color: 'var(--text-secondary)', marginBottom: '24px', fontSize: '0.9rem', lineHeight: '1.5' }}>
              Upload your system event logs below. Our Deep Learning Shield will analyze the traffic, map it to known MITRE Attack structures, and provide an easy-to-understand summary report.
            </p>
            
            <div 
              className="upload-dropzone"
              onDragOver={handleDragOver}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current.click()}
              style={{ minHeight: '200px', display: 'flex', flexDirection: 'column', justifyContent: 'center' }}
            >
              <input 
                type="file" 
                ref={fileInputRef} 
                onChange={(e) => setFile(e.target.files[0])}
                accept=".csv,.xml,.evtx,.txt,.log" 
              />
              {file ? (
                <div>
                  <p style={{ color: 'var(--accent-blue)', fontWeight: 500, fontSize: '1.1rem' }}>{file.name}</p>
                </div>
              ) : (
                <>
                  <ShieldIllustration className="dropzone-illustration" label="Cyber shield" />
                  <p style={{ fontSize: '1.1rem' }}>Click or drop log file here to begin</p>
                </>
              )}
            </div>
            
            <button 
              className="btn-primary" 
              onClick={handleUpload}
              disabled={!file || isUploading}
              style={{ padding: '16px', fontSize: '1.1rem', marginTop: '24px' }}
            >
              {isUploading ? <div className="spinner"></div> : 'Analyze and Generate Report'}
            </button>

            <button
              className="btn-secondary"
              onClick={handleConvertOnly}
              disabled={!file || isConverting}
              style={{ padding: '14px', fontSize: '1rem', marginTop: '12px' }}
            >
              {isConverting ? <div className="spinner"></div> : 'Convert EVTX to XML Only'}
            </button>

            {conversionResult && (
              <div style={{ marginTop: '16px', padding: '12px', borderRadius: '10px', border: '1px solid rgba(34, 197, 94, 0.35)', background: 'rgba(34, 197, 94, 0.08)' }}>
                <p style={{ marginBottom: '6px', fontWeight: 600 }}>Conversion Complete</p>
                <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>Source: {conversionResult.sourceFile}</p>
                <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>Generated: {conversionResult.generatedFile}</p>
                <button
                  className="btn-secondary"
                  onClick={() => downloadGeneratedXml(conversionResult.generatedFile)}
                  style={{ marginTop: '10px', padding: '10px', fontSize: '0.9rem' }}
                >
                  Download Generated XML
                </button>
              </div>
            )}
          </div>
        </aside>
        
        <section className="main-panel">
          {report ? (
             <div className="glass-panel" style={{ height: '100%' }}>
               <h2 style={{ fontSize: '1.6rem', marginBottom: '8px' }}>Security Insight Report</h2>
               <p style={{ color: 'var(--text-secondary)', marginBottom: '32px' }}>
                 Analysis for <strong>{report.filename}</strong>
               </p>
               
               {report.threats.length === 0 ? (
                 <div style={{ padding: '32px', background: 'rgba(34, 197, 94, 0.1)', border: '1px solid var(--success)', borderRadius: '12px' }}>
                      <h3 style={{ color: 'var(--success)', marginBottom: '12px' }}>✅ Routine Activity Detected</h3>
                      <p style={{ lineHeight: '1.6', marginBottom: '8px' }}>
                      We analyzed {report.itemsProcessed} events and found no malicious activity patterns in this log.
                    </p>
                    <p style={{ lineHeight: '1.6' }}>
                      Why this is routine: the event context matches expected behavior (for example local successful login signals), and anomaly-only spikes are filtered by MITRE-aware guardrails.
                    </p>
                 </div>
               ) : (
                 <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
                   <div style={{ padding: '24px', background: 'rgba(239, 68, 68, 0.1)', border: '1px solid var(--alert-critical)', borderRadius: '12px' }}>
                      <h3 style={{ color: 'var(--alert-critical)', marginBottom: '12px' }}>⚠️ Threats Detected</h3>
                      <p style={{ lineHeight: '1.6', marginBottom: '16px' }}>Our AI shield analyzed {report.itemsProcessed} log events and identified the following malicious activities:</p>
                   </div>
                   
                   {report.threats.map((threat, idx) => (
                    <div key={idx} style={{ padding: '24px', background: 'rgba(255,255,255,0.05)', borderRadius: '12px', position: 'relative', overflow: 'hidden' }}>
                      {/* Accuracy Progress Bar Background */}
                      <div style={{ position: 'absolute', top: 0, left: 0, height: '4px', width: '100%', background: 'rgba(255,255,255,0.1)' }}>
                          <div style={{ 
                              height: '100%', 
                              width: `${(threat.confidence * 100).toFixed(1)}%`, 
                              background: 'linear-gradient(90deg, var(--accent-blue), var(--accent-cyan))',
                              transition: 'width 1.5s ease-out'
                          }}></div>
                      </div>

                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
                          <h4 style={{ fontSize: '1.2rem', color: 'var(--accent-blue)' }}>{getThreatDisplayLabel(threat)}</h4>
                          <div style={{ textAlign: 'right' }}>
                              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '4px' }}>Confidence Score</span>
                              <span style={{ fontSize: '1.1rem', fontWeight: '700', color: 'var(--accent-cyan)' }}>{(threat.confidence * 100).toFixed(1)}%</span>
                          </div>
                      </div>
                      
                      <p style={{ fontSize: '1.05rem', lineHeight: '1.6', marginBottom: '16px' }}>
                        <strong>What this means:</strong> {threat.insight}
                      </p>
                      
                      <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                        <span style={{ background: 'rgba(255,255,255,0.1)', padding: '6px 12px', borderRadius: '6px', fontSize: '0.85rem' }}>
                          MITRE Tactic: <strong>{threat.tactic}</strong>
                        </span>
                        <span style={{ background: 'rgba(255,255,255,0.1)', padding: '6px 12px', borderRadius: '6px', fontSize: '0.85rem' }}>
                          MITRE Technique: <strong>{(threat.technique_name && !String(threat.technique || '').includes(threat.technique_name)) ? `${threat.technique} / ${threat.technique_name}` : threat.technique}</strong>
                        </span>
                        <span style={{ background: 'rgba(255,255,255,0.1)', padding: '6px 12px', borderRadius: '6px', fontSize: '0.85rem' }}>
                          Severity: <strong>{threat.severity}</strong>
                        </span>
                      </div>
                    </div>
                  ))}
                  {report.routines && report.routines.length > 0 && (
                    <div style={{ padding: '20px', borderRadius: '12px', border: '1px solid rgba(34, 197, 94, 0.22)', background: 'rgba(34, 197, 94, 0.06)' }}>
                      <h4 style={{ marginBottom: '10px', color: 'var(--success)' }}>Routine Events Observed</h4>
                      {report.routines.slice(0, 3).map((event, idx) => (
                        <p key={idx} style={{ fontSize: '0.95rem', lineHeight: '1.5', color: 'var(--text-secondary)' }}>
                          {event.threat_type}: {event.insight}
                        </p>
                      ))}
                    </div>
                  )}
                 </div>
               )}
             </div>
          ) : (
            <div className="glass-panel empty-report-panel" style={{ height: '100%', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <div className="empty-report-content">
                <ShieldIllustration className="empty-report-image" label="AI security shield" />
                <h3>AI Shield Is Ready</h3>
                <p style={{ color: 'var(--text-secondary)', fontSize: '1.02rem' }}>
                  Upload a log file to generate a clear threat report with MITRE mapping and confidence scoring.
                </p>
              </div>
            </div>
          )}
        </section>
      </main>
    </>
  );
};

export default Dashboard;
