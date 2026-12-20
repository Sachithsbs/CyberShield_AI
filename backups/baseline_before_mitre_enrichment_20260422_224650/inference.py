import torch
import numpy as np
import pandas as pd
import sys
import os
import joblib
import warnings
from sklearn.exceptions import InconsistentVersionWarning

# Add ml_pipeline to sys path to import the previously created models
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'ml_pipeline')))
from models.cnn_lstm import CNNLSTM
from models.autoencoder import AnomalyAutoencoder


def _safe_load_joblib_model(model_path):
    """Load joblib model, skipping incompatible sklearn artifacts by default."""
    allow_mismatch = os.getenv("IDS_ALLOW_SKLEARN_VERSION_MISMATCH", "0") == "1"
    try:
        with warnings.catch_warnings():
            if not allow_mismatch:
                warnings.filterwarnings("error", category=InconsistentVersionWarning)
            return joblib.load(model_path)
    except InconsistentVersionWarning as w:
        print(f"[WARNING] Skipping static classifier due to sklearn version mismatch: {w}")
        print("[WARNING] Retrain static model in this environment or set IDS_ALLOW_SKLEARN_VERSION_MISMATCH=1 to override.")
    except Exception as e:
        print(f"[WARNING] Could not load static classifier: {e}")
    return None

class IDSInferenceEngine:
    """
    Loads both deep learning models and executes them concurrently 
    over real-time extracted features to provide SOC metrics.
    """
    def __init__(self, num_features=3, seq_length=10, num_classes=8):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        # Initialize Models with exact architecture parameters
        self.cnn_lstm = CNNLSTM(num_features, num_classes).to(self.device).eval()
        self.autoencoder = AnomalyAutoencoder(num_features, seq_length).to(self.device).eval()
        
        # Load pre-trained weights if available
        cnn_lstm_path = os.path.join('..', 'ml_pipeline', 'saved_models', 'cnn_lstm_latest.pth')
        ae_path = os.path.join('..', 'ml_pipeline', 'saved_models', 'autoencoder_latest.pth')
        
        if os.path.exists(cnn_lstm_path):
            self.cnn_lstm.load_state_dict(torch.load(cnn_lstm_path, map_location=self.device))
            
        if os.path.exists(ae_path):
            self.autoencoder.load_state_dict(torch.load(ae_path, map_location=self.device))

        # Prefer a compatible tabular classifier when present.
        # This model is trained on the same 3 features produced by log_parser.
        self.static_classifier = None
        static_model_path = os.path.join('..', 'models', 'static_best_rf.joblib')
        if os.path.exists(static_model_path):
            self.static_classifier = _safe_load_joblib_model(static_model_path)
            if self.static_classifier is not None:
                print(f"[INFO] Loaded static classifier: {static_model_path}")
        
        # Threshold for statistically identifying zero-day anomalous behaviors
        # Raised to 2.5 to prevent false positives on simple local logons
        self.anomaly_threshold = 2.5 
        
    def predict(self, features_df):
        """
        Executes parallel inference of known classifications and zero-day anomalies.
        """
        # Feature DataFrame should be properly scaled by log_parser
        if features_df.empty:
            return []
            
        seq_length = 10
        
        # Padding Strategy: If we have fewer than 10 events, we pad with the first event 
        # to ensure the DL models (CNN-LSTM/Autoencoder) get a full sequence window.
        if len(features_df) < seq_length:
            print(f"--- Padding sequence: Found {len(features_df)} events, padding to {seq_length} ---")
            last_row = features_df.iloc[-1:]
            padding = pd.concat([last_row] * (seq_length - len(features_df)))
            padded_features = pd.concat([features_df, padding])
            data = padded_features.values[:seq_length]
            max_samples = 1
        else:
            max_samples = min(20, len(features_df) // seq_length)
            data = features_df.values[:max_samples * seq_length]
            
        # Shape: (batch_size, seq_length, num_features)
        tensor_data = torch.tensor(data, dtype=torch.float32).reshape(max_samples, seq_length, -1).to(self.device)
        
        predictions = []
        
        # 1. Supervised Signature Classification
        # Prefer static classifier if available; fallback to CNN-LSTM.
        if self.static_classifier is not None:
            cls_rows = []
            for i in range(max_samples):
                row = features_df.iloc[i * seq_length][['Event ID', 'IsRemote', 'LogonType']].values
                cls_rows.append(row)

            cls_input = np.asarray(cls_rows, dtype=np.float32)
            predicted_classes = self.static_classifier.predict(cls_input)

            if hasattr(self.static_classifier, 'predict_proba'):
                probabilities = self.static_classifier.predict_proba(cls_input)
            else:
                # Confidence fallback when probability API is unavailable.
                n_classes = int(max(8, np.max(predicted_classes) + 1))
                probabilities = np.zeros((len(predicted_classes), n_classes), dtype=np.float32)
                for idx, cls in enumerate(predicted_classes):
                    probabilities[idx, int(cls)] = 0.95
        else:
            with torch.no_grad():
                class_logits = self.cnn_lstm(tensor_data)
                probabilities = torch.softmax(class_logits, dim=1).cpu().numpy()
                predicted_classes = np.argmax(probabilities, axis=1)
            
        # 2. Unsupervised Zero-Day Anomaly Detection (Autoencoder)
        with torch.no_grad():
            reconstructed = self.autoencoder(tensor_data)
            # MSE per sample
            mse_losses = torch.mean((reconstructed - tensor_data)**2, dim=[1,2]).cpu().numpy()
            
        for i in range(max_samples):
            conf = probabilities[i][predicted_classes[i]]
            is_anomaly = bool(mse_losses[i] > self.anomaly_threshold)
            
            # Isolate original features for deterministic SOC reporting
            raw_row = features_df.iloc[i * seq_length]
            
            # Use Decimal-safe restoration to prevent rounding errors on float32
            raw_val = float(raw_row['Event ID'])
            orig_eid = int(round((raw_val * 1000.0) + 4600.0))
            is_remote_val = float(raw_row['IsRemote'])
            
            predictions.append({
                "predicted_class_id": int(predicted_classes[i]),
                "confidence": float(conf),
                "is_anomaly": is_anomaly,
                "reconstruction_error": float(mse_losses[i]),
                "is_remote": bool(is_remote_val > 0.5),
                "event_id": orig_eid
            })
            
        return predictions

# Singleton instance initialized when backend loads
inference_engine = IDSInferenceEngine()
