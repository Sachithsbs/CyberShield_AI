# Architecture Diagram Notes

This document provides diagram-first notes for the current Cybersecurity Shield AI implementation.

## 1. High-Level Runtime Architecture

```mermaid
flowchart LR
	U[Analyst User] --> F[React Dashboard\nfrontend/src/components/Dashboard.jsx]
	F -->|POST /upload-log| B[FastAPI Backend\nbackend/main.py]
	F -->|POST /convert-evtx| B
	F -->|GET /download-generated-xml| B

	B --> P[Log Parser\nbackend/log_parser.py]
	B --> X[EVTX XML Exporter\nbackend/evtx_xml_exporter.py]
	B --> I[Inference Engine\nbackend/inference.py]
	I --> S[Static Classifier\nmodels/static_best_rf.joblib]
	I --> C[CNN-LSTM\nml_pipeline/models/cnn_lstm.py]
	I --> A[Autoencoder\nml_pipeline/models/autoencoder.py]
	B --> M[MITRE Mapper\nbackend/mitre_mapper.py]
	M --> F
```

## 2. Sequence: Analyze Upload Flow (`/upload-log`)

```mermaid
sequenceDiagram
	autonumber
	participant U as User
	participant FE as Frontend Dashboard
	participant API as FastAPI main.py
	participant PARSER as log_parser.py
	participant INF as inference.py
	participant MAP as mitre_mapper.py

	U->>FE: Select file and click Analyze
	FE->>API: POST /upload-log (multipart file)
	API->>API: Read file bytes

	alt File extension is .evtx
		API->>API: Try export_evtx_to_xml(...)
	end

	API->>PARSER: extract_features(raw_bytes, filename)
	PARSER-->>API: DataFrame(Event ID, IsRemote, LogonType)

	alt No features extracted
		API-->>FE: error + optional generated_xml metadata
		FE-->>U: Show error alert
	else Features available
		API->>INF: predict(features_df)
		INF-->>API: prediction list
		loop for each prediction
			API->>MAP: analyze_threat(prediction)
			MAP-->>API: MITRE threat record
		end
		API-->>FE: status + features_extracted + alerts[]
		FE-->>U: Render security report cards
	end
```

## 3. Sequence: Convert EVTX Flow (`/convert-evtx` + download)

```mermaid
sequenceDiagram
	autonumber
	participant U as User
	participant FE as Frontend Dashboard
	participant API as FastAPI main.py
	participant EXP as evtx_xml_exporter.py
	participant FS as Project Root Filesystem

	U->>FE: Select .evtx and click Convert EVTX to XML Only
	FE->>API: POST /convert-evtx
	API->>EXP: export_evtx_to_xml(raw_bytes,...)
	EXP->>FS: Save <name>_generated.xml
	FS-->>EXP: saved path
	EXP-->>API: generated_xml_path
	API-->>FE: generated file/path + download_url

	FE->>API: GET /download-generated-xml?filename=...
	API->>FS: Validate path and open file
	FS-->>API: file bytes
	API-->>FE: FileResponse(application/xml)
	FE-->>U: Browser download starts
```

## 4. Sequence: Inference Engine Internal Decision Path

```mermaid
sequenceDiagram
	autonumber
	participant API as main.py
	participant INF as IDSInferenceEngine
	participant STAT as static_best_rf.joblib
	participant DL as CNN-LSTM
	participant AE as Autoencoder
	participant MAP as mitre_mapper.py

	API->>INF: predict(features_df)
	INF->>INF: Build sequence windows (len=10)

	alt static classifier loaded
		INF->>STAT: predict / predict_proba
		STAT-->>INF: class_id + confidence
	else static model unavailable
		INF->>DL: forward(sequence tensor)
		DL-->>INF: logits -> softmax confidence
	end

	INF->>AE: reconstruct(sequence tensor)
	AE-->>INF: reconstruction_error per window
	INF->>INF: is_anomaly = mse > 2.5
	INF-->>API: predicted_class_id, confidence, is_anomaly, event_id, is_remote

	API->>MAP: analyze_threat(...)
	MAP->>MAP: Apply overrides (event_id=1102 or is_remote)
	MAP-->>API: threat_type, tactic, technique, severity, confidence
```

## 5. Model and Rule Composition Notes

- Runtime supervised classification is static-model-first, CNN-LSTM fallback.
- Autoencoder always runs to produce anomaly context.
- MITRE mapper can override model class by deterministic rules.
- Effective runtime feature vector is currently 3-dimensional:
  - Event ID
  - IsRemote
  - LogonType

## 6. Training and Evaluation Relationship

```mermaid
flowchart TD
	D1[data/windows_events_train.csv] --> DS[ml_pipeline/dataset.py]
	D2[data/windows_events_test.csv] --> DS
	DS --> T1[train.py\nCNN-LSTM + Autoencoder]
	DS --> E[evaluate.py]
	T1 --> SM1[ml_pipeline/saved_models/*.pth]
	D1 --> T2[train_joblib_model.py]
	D2 --> T2
	T2 --> SM2[models/static_best_rf.joblib]
	SM1 --> E
	SM2 --> E
	E --> APISTART[backend startup metrics log]
```

## 7. Operational Notes for Demos

- Launch script: `start_shield.bat`
- Backend default URL: `http://127.0.0.1:8888`
- Frontend default URL: `http://localhost:5173`
- Recommended demo sequence:
  1. Convert EVTX to XML.
  2. Verify downloaded XML.
  3. Upload XML for analysis.

## 8. MITRE Data Provenance and Runtime Guardrails

- `data/mitre_tree.json` is generated from official MITRE ATT&CK Enterprise STIX.
- Generation script: `scripts/build_mitre_datasets.py`.
- `data/eventid_attack_map_preprocessed.csv` is validated against ATT&CK techniques/tactics.
- Runtime mapper enforces tactic-technique consistency.
- Safe guardrail suppresses false high alerts for low-risk local successful logon contexts (for example Event ID 4624 with no remote indicator).

