# Cybersecurity Shield AI: Architecture and End-to-End Technical Documentation

## 1. Purpose and Scope
Cybersecurity Shield AI is a Windows-log-focused intrusion detection application with:
- A React frontend dashboard for upload and analyst reporting.
- A FastAPI backend for ingestion, parsing, model inference, and threat mapping.
- A hybrid ML layer (supervised classification + unsupervised anomaly detection).

This document reflects the current implementation in code.

## 2. Runtime Components

### 2.1 Frontend
- Stack: React + Vite.
- Main view: upload panel + report panel.
- Core user actions:
	- Analyze uploaded logs.
	- Convert EVTX to XML.
	- Download generated XML.

### 2.2 Backend
- Stack: FastAPI.
- Core endpoints:
	- `GET /` health check.
	- `POST /upload-log` parse, infer, map, and return alerts.
	- `POST /convert-evtx` convert EVTX to simplified XML only.
	- `GET /download-generated-xml` download previously generated XML.

### 2.3 ML Layer
- Supervised path:
	- Static classifier (`static_best_rf.joblib`) is preferred if available and version-compatible.
	- CNN-LSTM is fallback if static model is unavailable.
- Unsupervised path:
	- Autoencoder computes reconstruction error for anomaly signals.

## 3. End-to-End Data Flow

### Flow A: Analyze Upload (`POST /upload-log`)
1. User uploads file from dashboard.
2. Backend reads bytes.
3. If file extension is `.evtx`, backend attempts EVTX-to-XML conversion for convenience.
4. Parser extracts features from raw bytes.
5. If no features extracted:
	- Returns error plus generated XML metadata (if conversion succeeded).
6. If features are extracted:
	- Inference engine generates class predictions and anomaly signals.
	- MITRE mapper converts predictions to analyst-facing threat records.
	- Safe records are filtered out.
7. Response returns filename, features count, and alerts.

### Flow B: Convert EVTX (`POST /convert-evtx`)
1. User uploads an `.evtx` file.
2. Backend converts EVTX records into a simplified `<Events>` XML structure.
3. File is saved into project root as `<original>_generated.xml`.
4. Response returns generated filename/path and download URL.

### Flow C: Download Generated XML (`GET /download-generated-xml`)
1. Frontend requests file by basename.
2. Backend validates:
	- extension is `.xml`
	- path remains inside project root
	- file exists
3. Backend returns XML as file attachment.

### Flow D: Frontend UX Sequence
1. User selects file in drag/drop zone.
2. User chooses:
	- Analyze and Generate Report.
	- Convert EVTX to XML Only.
3. For convert:
	- frontend triggers auto-download.
	- manual download button remains available.
4. For analyze:
	- frontend summarizes alert severities and threat cards.

## 4. Feature Engineering and Parsing

### 4.1 Supported Inputs
- `.json`
- `.evtx`
- `.xml`
- `.csv`

### 4.2 Extracted Feature Vector
The model-facing feature set is fixed to 3 fields:
- `Event ID`
- `IsRemote`
- `LogonType`

### 4.3 EVTX and XML extraction strategy
- Regex-first extraction for speed.
- XML tree fallback for namespace robustness and non-standard formatting.
- Non-numeric LogonType values default to 0 (event is not dropped).

### 4.4 Scaling behavior
- For runtime inference, `Event ID` is scaled as:
	- `(EventID - 4600) / 1000`
- `IsRemote` and `LogonType` remain numeric values from parser.

## 5. Model Architecture and Decision Logic

### 5.1 Supervised classifier path
- Preferred model: `models/static_best_rf.joblib`.
- If static model is present and compatible, it is used first.
- If static model is missing/incompatible, CNN-LSTM path is used.

### 5.2 CNN-LSTM behavior
- Input is shaped as `(batch, seq_len=10, num_features)`.
- If `num_features >= 4`, Conv1D blocks are applied before LSTM.
- In this project, features are 3, so CNN conv path is bypassed and LSTM operates directly on 3-feature sequences.

### 5.3 Autoencoder behavior
- Sequence is flattened, encoded to latent vector, decoded, and reshaped.
- Reconstruction MSE is computed per sequence.
- `is_anomaly = mse > 2.5`.

### 5.4 Threat mapping and deterministic overrides
Predicted class IDs are mapped to MITRE metadata. Then expert rules override when required:
- `event_id == 1102` forces Defense Evasion class.
- `is_remote == True` forces Remote Access Attack class.
- If class resolves to Normal but anomaly is true, output becomes `Anomalous Login Pattern`.

### 5.5 Confidence shaping
- Base confidence comes from supervised model probabilities.
- Overridden classes are clamped to realistic UI values.
- Final confidence is capped at 0.92.

## 6. Training and Evaluation Pipeline

### 6.1 Dataset handling
- `CICIDSDataset` loads CSV, strips columns, drops inf/NaN rows.
- Uses sliding windows with sequence length 10.
- Label for each window = label of final event in that window.

### 6.2 Training scripts
- `train.py` trains:
	- CNN-LSTM with CrossEntropy.
	- Autoencoder with MSE.
- Saves `.pth` models in `ml_pipeline/saved_models`.

### 6.3 Static model training
- `train_joblib_model.py` trains shallow decision tree (`max_depth=2`) on three features.
- Saves model to `models/static_best_rf.joblib`.

### 6.4 Evaluation logic
- `evaluate.py` computes metrics for static and deep models.
- Selects the best candidate by weighted F1.
- Includes safe loading guard for sklearn version mismatch.

## 7. File-by-File Reference

### Root
- `README.md`: high-level project intro and usage notes (some values may be older than current runtime).
- `FINAL_PROJECT_DOCUMENTATION.md`: this detailed reference.
- `start_shield.bat`: Windows launcher for backend/frontend.
- `test_api.py`: simple API upload smoke test (currently points to port 8000; runtime uses 8888).
- `test_inference.py`: parser + inference smoke test on sample CSV.
- `test_xml_parsing.py`: parser unit-style check for XML remote detection.

### Backend
- `backend/main.py`: API entrypoint and all routes.
- `backend/log_parser.py`: ingestion parser and feature extraction.
- `backend/inference.py`: model loading, sequence batching, supervised + anomaly inference.
- `backend/mitre_mapper.py`: class-to-MITRE mapping and deterministic rule overrides.
- `backend/evtx_xml_exporter.py`: EVTX to simplified XML conversion.
- `backend/requirements.txt`: backend dependencies.

### ML Pipeline
- `ml_pipeline/dataset.py`: dataloaders, scaling, encoding, sliding windows.
- `ml_pipeline/train.py`: deep model training.
- `ml_pipeline/train_joblib_model.py`: static model training.
- `ml_pipeline/evaluate.py`: performance evaluation and model candidate selection.
- `ml_pipeline/models/cnn_lstm.py`: supervised architecture.
- `ml_pipeline/models/autoencoder.py`: anomaly architecture.
- `ml_pipeline/requirements.txt`: ML dependencies.
- `ml_pipeline/__init__.py`: package marker.

### Frontend
- `frontend/src/main.jsx`: React bootstrap.
- `frontend/src/App.jsx`: top-level app container.
- `frontend/src/components/Dashboard.jsx`: upload, conversion, download, and report UI logic.
- `frontend/src/index.css`: dashboard visual styling.
- `frontend/vite.config.js`: Vite config.
- `frontend/package.json`: frontend scripts and dependencies.

## 8. Runtime Ports and Conventions
- Backend API: `127.0.0.1:8888`.
- Frontend dev server: `localhost:5173`.
- Launcher resolves Python from `.venv`, then `venv`, then system python.

## 9. Safety and Compatibility Guards
- Static model loading is protected against sklearn version mismatch.
- EVTX conversion supports only local generated XML download by basename.
- Download endpoint includes path traversal checks.

## 10. Known Limitations
- Effective feature space is currently only 3 fields, making supervised decisions simple.
- For 3 features, CNN branch in CNN-LSTM is bypassed by design.
- Static classifier is shallow and can underperform minority classes.
- Some helper/test scripts still reference older backend port 8000.

## 11. Suggested Next Improvements
1. Add richer parser features (process, user, host, source fields) and retrain deep model with full feature vectors.
2. Move static classifier to class-balanced ensemble and compare macro-F1.
3. Align all scripts/docs to single canonical backend port (8888).
4. Add backend endpoint to return parser diagnostics for dropped records.

## 12. Final 2026 Update (Implemented)

This project now includes an ATT&CK-grounded mapping pipeline with generated datasets and consistency checks:
- Official MITRE ATT&CK Enterprise STIX is pulled by script and transformed into a runtime tree dataset.
- Event ID mapping is preprocessed and validated against the ATT&CK tree.
- Runtime mapping enforces tactic-technique consistency and prevents mismatched ATT&CK pairs.
- Safe guardrail logic prevents false-positive high alerts for common local successful login contexts.

Key files:
- `scripts/build_mitre_datasets.py`
- `data/mitre_tree.json`
- `data/mitre_tree_metadata.json`
- `data/eventid_attack_map_preprocessed.csv`

## 13. Complete Walkthrough (Current Runtime)

1. Analyst uploads `.xml`, `.evtx`, `.csv`, or `.json` from the dashboard.
2. Backend parser extracts a 3-feature vector per event:
	- `Event ID`
	- `IsRemote`
	- `LogonType`
3. Inference engine builds sequence windows (length 10).
4. Supervised classification path runs:
	- Static classifier first (`models/static_best_rf.joblib`) when available.
	- CNN-LSTM fallback when static classifier is unavailable.
5. Autoencoder runs in parallel to compute reconstruction error and anomaly context.
6. Mapper enriches output with EventID mapping + MITRE tree context.
7. Mapper applies deterministic override rules (for example Event ID 1102, remote access signals).
8. Mapper enforces ATT&CK-valid tactic-technique alignment.
9. Safe guardrail suppresses false high anomaly alerts for known low-risk local success cases.
10. Frontend displays only non-safe alerts in threat cards; safe outcomes show a green safe message.

## 14. Model Responsibility Matrix

### Static Classifier (`models/static_best_rf.joblib`)
- Primary role: fast supervised class prediction for known patterns.
- Input: single-row feature snapshots derived from each sequence window.
- Output: class ID + confidence/probability.

### CNN-LSTM (`ml_pipeline/models/cnn_lstm.py`)
- Role: deep supervised fallback when static model is unavailable.
- Input: sequence tensors of shape `(batch, 10, 3)`.
- Output: class logits -> class ID + confidence.

### Autoencoder (`ml_pipeline/models/autoencoder.py`)
- Role: anomaly context (zero-day style behavior drift signal).
- Input: same sequence tensors.
- Output: reconstruction error and `is_anomaly` using threshold `2.5`.

### MITRE Mapper (`backend/mitre_mapper.py`)
- Role: convert model math into SOC-readable ATT&CK alerts.
- Responsibilities:
  - apply EventID mapping + risk score
  - resolve technique name/sub-techniques from MITRE tree
  - enforce tactic-technique validity
  - apply deterministic rule overrides
  - return user-facing severity/insight/confidence fields

## 15. Safe-vs-Threat Decision Rules (Current)

- Threat cards are shown only when returned severity is not `Safe`.
- A local successful login context (`4624`, no remote indicator, low mapped risk) is treated as safe even if anomaly score spikes in isolation.
- Remote indicators and explicitly high-risk events still escalate according to mapping and rule logic.

## 16. Operational Runbook (Windows)

1. Start system: run `start_shield.bat` from repo root.
2. Backend URL: `http://127.0.0.1:8888`
3. Frontend URL: `http://localhost:5173`
4. Recommended demo path:
	- convert EVTX to XML
	- verify generated download
	- upload XML for analysis

Rollback support:
- Baseline backup folder: `backups/baseline_before_mitre_enrichment_*`
- Restore script: `restore_baseline.ps1`

