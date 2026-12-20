import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

const metricLabel = (value) => `${(Number(value || 0) * 100).toFixed(1)}%`;

const chartGrid = {
  stroke: 'rgba(157, 228, 220, 0.12)',
  strokeDasharray: '4 4',
};

const axisStyle = {
  fill: 'rgba(221, 248, 243, 0.72)',
  fontSize: 12,
};

const tooltipStyle = {
  background: 'rgba(5, 23, 25, 0.94)',
  border: '1px solid rgba(113, 218, 205, 0.3)',
  borderRadius: 12,
  color: '#ddf8f3',
};

const formatReportRows = (classificationReport) => {
  return Object.entries(classificationReport || {})
    .filter(([key, value]) => typeof value === 'object' && value !== null && !['accuracy', 'macro avg', 'weighted avg'].includes(key))
    .map(([label, value]) => ({
      label,
      precision: Number(value.precision || 0),
      recall: Number(value.recall || 0),
      f1: Number(value['f1-score'] || 0),
      support: Number(value.support || 0),
    }));
};

const buildComparisonRows = (candidates) => {
  return (candidates || []).map((candidate) => ({
    name: candidate.name || candidate.model_used || 'Model',
    accuracy: Number(candidate.accuracy || 0),
    precision: Number(candidate.precision || 0),
    recall: Number(candidate.recall || 0),
    f1: Number(candidate.f1 || 0),
  }));
};

const buildRocRows = (rocCurve) => {
  if (!rocCurve || !Array.isArray(rocCurve.fpr) || !Array.isArray(rocCurve.tpr)) {
    return [];
  }

  return rocCurve.fpr.map((fpr, index) => ({
    fpr: Number(fpr || 0),
    tpr: Number(rocCurve.tpr[index] || 0),
  }));
};

const buildLossRows = (history) => {
  const cnn = Array.isArray(history?.cnn_lstm_loss) ? history.cnn_lstm_loss : [];
  const ae = Array.isArray(history?.autoencoder_loss) ? history.autoencoder_loss : [];
  const maxLength = Math.max(cnn.length, ae.length);

  return Array.from({ length: maxLength }, (_, index) => ({
    epoch: index + 1,
    cnnLoss: index < cnn.length ? Number(cnn[index]) : null,
    aeLoss: index < ae.length ? Number(ae[index]) : null,
  }));
};

const buildBinaryConfusion = (matrix, labels) => {
  if (!Array.isArray(matrix) || matrix.length < 2) {
    return { matrix, labels };
  }

  if (matrix.length === 2 && matrix[0]?.length === 2) {
    return { matrix, labels };
  }

  const normalizedLabels = (labels || []).map((label) => String(label).toLowerCase());
  let normalIndex = normalizedLabels.findIndex((label) => label.includes('normal'));
  if (normalIndex < 0) {
    normalIndex = 0;
  }

  const attackIndexes = matrix
    .map((_, index) => index)
    .filter((index) => index !== normalIndex);

  let tn = 0;
  let fp = 0;
  let fn = 0;
  let tp = 0;

  // Normal (actual) row
  matrix[normalIndex].forEach((value, colIndex) => {
    const count = Number(value || 0);
    if (colIndex === normalIndex) {
      tn += count;
    } else {
      fp += count;
    }
  });

  // Attack (actual) rows
  attackIndexes.forEach((rowIndex) => {
    matrix[rowIndex].forEach((value, colIndex) => {
      const count = Number(value || 0);
      if (colIndex === normalIndex) {
        fn += count;
      } else {
        tp += count;
      }
    });
  });

  return {
    matrix: [
      [tn, fp],
      [fn, tp],
    ],
    labels: ['Normal', 'Attack'],
  };
};

const cellColor = (value, maxValue) => {
  if (!maxValue) {
    return 'rgba(41, 186, 168, 0.12)';
  }

  const intensity = Math.max(0.08, Math.min(0.92, Number(value || 0) / maxValue));
  return `rgba(41, 186, 168, ${0.12 + intensity * 0.65})`;
};

const MetricPill = ({ label, value }) => (
  <div className="evaluation-pill">
    <span>{label}</span>
    <strong>{value}</strong>
  </div>
);

const ModelReport = ({ report }) => {
  if (!report) {
    return (
      <section className="glass-panel evaluation-panel">
        <div className="evaluation-header">
          <div>
            <h2>Model Evaluation Snapshot</h2>
            <p>Loading comparative metrics from the backend...</p>
          </div>
        </div>
      </section>
    );
  }

  const candidates = buildComparisonRows(report.candidates || []);
  const bestReport = report.classification_report || {};
  const classificationRows = formatReportRows(bestReport);
  const rocRows = buildRocRows(report.roc_curve);
  const lossRows = buildLossRows(report.training_history);
  const labelNames = Array.isArray(report.label_names) ? report.label_names : [];
  const confusionMatrix = Array.isArray(report.confusion_matrix) ? report.confusion_matrix : [];
  const binaryConfusion = buildBinaryConfusion(confusionMatrix, labelNames);
  const confusionMatrixUsed = Array.isArray(binaryConfusion.matrix) ? binaryConfusion.matrix : [];
  const confusionLabelsUsed = Array.isArray(binaryConfusion.labels) ? binaryConfusion.labels : [];
  const maxMatrixValue = confusionMatrixUsed.flat().reduce((max, value) => Math.max(max, Number(value || 0)), 0);

  return (
    <section className="glass-panel evaluation-panel">
      <div className="evaluation-header">
        <div>
          <h2>Model Evaluation Snapshot</h2>
          <p>Comparative metrics, confusion data, and ROC/loss curves rendered from the backend evaluation run.</p>
        </div>
        <div className="evaluation-badges">
          <MetricPill label="Best Model" value={report.name || report.model_used || 'Unknown'} />
          <MetricPill label="Accuracy" value={metricLabel(report.accuracy)} />
          <MetricPill label="Weighted F1" value={metricLabel(report.f1)} />
        </div>
      </div>

      <div className="evaluation-summary-grid">
        <div className="evaluation-stat">
          <span>Precision</span>
          <strong>{metricLabel(report.precision)}</strong>
        </div>
        <div className="evaluation-stat">
          <span>Recall</span>
          <strong>{metricLabel(report.recall)}</strong>
        </div>
        <div className="evaluation-stat">
          <span>Support</span>
          <strong>{Number(report.support || 0).toLocaleString()}</strong>
        </div>
        <div className="evaluation-stat">
          <span>ROC AUC</span>
          <strong>{report.roc_curve?.auc ? Number(report.roc_curve.auc).toFixed(3) : 'N/A'}</strong>
        </div>
      </div>

      <div className="evaluation-grid">
        <div className="evaluation-card evaluation-card-wide">
          <h3>Comparative Analysis</h3>
          <div className="chart-box">
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={candidates} margin={{ top: 10, right: 18, left: 0, bottom: 8 }}>
                <CartesianGrid {...chartGrid} />
                <XAxis dataKey="name" tick={axisStyle} />
                <YAxis tick={axisStyle} domain={[0, 1]} tickFormatter={metricLabel} />
                <Tooltip contentStyle={tooltipStyle} formatter={(value) => metricLabel(value)} />
                <Bar dataKey="accuracy" fill="#29baa8" radius={[8, 8, 0, 0]} />
                <Bar dataKey="f1" fill="#5ed8c8" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="evaluation-card">
          <h3>ROC Curve</h3>
          {rocRows.length > 1 ? (
            <div className="chart-box">
              <ResponsiveContainer width="100%" height={280}>
                <LineChart data={rocRows} margin={{ top: 10, right: 18, left: 0, bottom: 8 }}>
                  <CartesianGrid {...chartGrid} />
                  <XAxis dataKey="fpr" tick={axisStyle} domain={[0, 1]} tickFormatter={metricLabel} />
                  <YAxis tick={axisStyle} domain={[0, 1]} tickFormatter={metricLabel} />
                  <Tooltip contentStyle={tooltipStyle} formatter={(value) => metricLabel(value)} />
                  <Line type="monotone" dataKey="tpr" stroke="#5ed8c8" strokeWidth={3} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="evaluation-empty-copy">ROC data is unavailable for the currently loaded model.</p>
          )}
        </div>

        <div className="evaluation-card">
          <h3>Loss Curve</h3>
          {lossRows.length > 0 ? (
            <div className="chart-box">
              <ResponsiveContainer width="100%" height={280}>
                <AreaChart data={lossRows} margin={{ top: 10, right: 18, left: 0, bottom: 8 }}>
                  <CartesianGrid {...chartGrid} />
                  <XAxis dataKey="epoch" tick={axisStyle} />
                  <YAxis tick={axisStyle} />
                  <Tooltip contentStyle={tooltipStyle} />
                  <Area type="monotone" dataKey="cnnLoss" stroke="#29baa8" fill="rgba(41, 186, 168, 0.2)" strokeWidth={2} />
                  <Area type="monotone" dataKey="aeLoss" stroke="#5ed8c8" fill="rgba(94, 216, 200, 0.14)" strokeWidth={2} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="evaluation-empty-copy">Run the training script once to generate epoch loss history for this chart.</p>
          )}
        </div>
      </div>

      <div className="evaluation-bottom-grid">
        <div className="evaluation-card">
          <h3>Confusion Matrix</h3>
          {confusionMatrixUsed.length > 0 ? (
            <div className="confusion-wrap">
              <div className="confusion-grid" style={{ gridTemplateColumns: `repeat(${(confusionMatrixUsed[0] || []).length + 1}, minmax(44px, 1fr))` }}>
                <div className="confusion-corner">Actual \ Pred</div>
                {(confusionLabelsUsed.length ? confusionLabelsUsed : (confusionMatrixUsed[0] || []).map((_, index) => `C${index}`)).map((label) => (
                  <div key={`col-${label}`} className="confusion-label">
                    {label}
                  </div>
                ))}
                {confusionMatrixUsed.map((row, rowIndex) => (
                  <React.Fragment key={`row-${rowIndex}`}>
                    <div className="confusion-label confusion-row-label">
                      {confusionLabelsUsed[rowIndex] || `C${rowIndex}`}
                    </div>
                    {row.map((value, colIndex) => (
                      <div
                        key={`cell-${rowIndex}-${colIndex}`}
                        className="confusion-cell"
                        style={{ background: cellColor(value, maxMatrixValue) }}
                        title={`${confusionLabelsUsed[rowIndex] || `C${rowIndex}`} → ${confusionLabelsUsed[colIndex] || `C${colIndex}`}: ${value}`}
                      >
                        {value}
                      </div>
                    ))}
                  </React.Fragment>
                ))}
              </div>
            </div>
          ) : (
            <p className="evaluation-empty-copy">Confusion matrix is unavailable for the current evaluation run.</p>
          )}
        </div>

        <div className="evaluation-card evaluation-card-wide">
          <h3>Classification Report</h3>
          {classificationRows.length > 0 ? (
            <div className="report-table-wrap">
              <table className="report-table">
                <thead>
                  <tr>
                    <th>Label</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1</th>
                    <th>Support</th>
                  </tr>
                </thead>
                <tbody>
                  {classificationRows.map((row) => (
                    <tr key={row.label}>
                      <td>{row.label}</td>
                      <td>{metricLabel(row.precision)}</td>
                      <td>{metricLabel(row.recall)}</td>
                      <td>{metricLabel(row.f1)}</td>
                      <td>{Number(row.support || 0)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="evaluation-empty-copy">Classification report data is unavailable for the current evaluation run.</p>
          )}
        </div>
      </div>
    </section>
  );
};

export default ModelReport;
