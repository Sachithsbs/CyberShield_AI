# Cyber Defence Framework: Deep Learning IDS

Welcome to the **Deep Learning Intrusion Detection System (IDS)** project! 

This cyber defence framework implements a state-of-the-art hybrid deep learning pipeline designed to detect both known network attack patterns and previously unseen (zero-day) anomalous behaviors from system and network telemetry. The system bridges the gap between academic IDS experimentation and operational Security Operations Center (SOC) workflows.

## 🚀 Key Features

* **Hybrid Deep Learning Pipeline:**
  * **Supervised Detection (CNN-LSTM):** Extracts spatial relationships and multi-stage temporal behaviors to identify known, mapped attacks (e.g., Botnets, DDoS, SQL Injection, Brute Force).
  * **Unsupervised Anomaly Detection (Autoencoder):** Continuously reconstructs normal behavior; flags high reconstruction errors as potential zero-day threats.
* **SOC-Ready Alerting (MITRE ATT&CK):** Automatically categorizes network events and mathematical predictions into actionable MITRE ATT&CK tactics and techniques.
* **Premium Dashboard:** A modern, beautiful, glassmorphic dark-mode web application (React + Vite) designed for security analysts to upload telemetry logs and view threats dynamically in real time.

---

## 🏗️ Project Architecture

```
DeepLearningIDS/
├── backend/                       # FastAPI Server
│   ├── main.py                    # Entry point for the `/upload-log` API
│   ├── inference.py               # Loads models and executes concurrent inference
│   ├── log_parser.py              # Logic to parse raw uploaded CSV telemetry
│   ├── mitre_mapper.py            # Logic matching raw labels to MITRE ATT&CK
│   └── requirements.txt           # API dependencies
├── frontend/                      # React SOC Dashboard
│   ├── src/components/            # UI components handling drag-and-drop log ingestion
│   ├── src/index.css              # Premium dark-mode styling
│   └── package.json               # JavaScript dependencies
├── ml_pipeline/                   # Data Engineering & Model Training
│   ├── models/                    
│   │   ├── cnn_lstm.py            # Neural network architecture for supervised IDs
│   │   └── autoencoder.py         # Neural network architecture for anomalies
│   ├── dataset.py                 # PyTorch DataLoader logic for temporal sliding windows
│   ├── generate_dummy_data.py     # Generates a synthetic dataset for quick testing
│   ├── train.py                   # Model training loops
│   └── saved_models/              # Where the compiled .pth weight files are saved
├── data/                          # Location for the CICIDS CSV datasets
└── venv/                          # Python virtual environment
```

---

## 🧠 Model Training & Data Generation

The architecture natively supports datasets modeled after the **CICIDS 2017/2018** collection. 

**Quick Start (Instant Testing):**
Because the real CICIDS dataset is multiple gigabytes, we created a utility script to generate a synthetic dataset and train the models instantly:
```bash
cd ml_pipeline
python generate_dummy_data.py
python train.py
```
This process generates `cicids_train_sample.csv` inside the `data/` folder, trains the models for 3 epochs, and drops the compiled `.pth` weight files into `ml_pipeline/saved_models/`. *(This has already been run for you during initialization).*

---

## 💻 How to Run the Application

Once your models are trained, you can start up the cyber defence framework:

### 1. Launch the Backend Inference API
The Python backend processes uploaded log files, executes both models concurrently, and maps the alerts.
```powershell
# Open a new terminal
cd d:\DataScience\DeepLearningIDS
.\venv\Scripts\Activate.ps1
cd backend
uvicorn main:app --reload --port 8000
```
*Your API will be running at `http://localhost:8000`*

### 2. Launch the Frontend SOC Dashboard
The React frontend provides the analyst monitoring dashboard.
```powershell
# Open a second terminal
cd d:\DataScience\DeepLearningIDS\frontend
npm install
npm run dev
```
*Your interactive dashboard will be running at `http://localhost:5173`*

### 3. Usage
- Open your browser to the local frontend link.
- Drag and drop any 78-column CSV (like the generated `data/cicids_train_sample.csv`) into the ingestion widget on the left side of the dashboard.
- Watch as the backend extracts the data, runs the parallel inferences, and feeds actionable MITRE-mapped threats into the live alert feed!
