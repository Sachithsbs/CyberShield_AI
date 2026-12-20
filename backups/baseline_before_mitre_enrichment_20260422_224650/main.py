from fastapi import FastAPI, UploadFile, File, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
import pandas as pd
import re
import os
import sys

from log_parser import extract_features
from inference import inference_engine
from mitre_mapper import analyze_threat
from evtx_xml_exporter import export_evtx_to_xml

# Load developer metrics on startup
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'ml_pipeline')))
from evaluate import evaluate_performance

app = FastAPI(title="Cyber Defence API - IDS Interface")

@app.on_event("startup")
async def startup_event():
    print("\n--- SYSTEM STARTUP: CYBER SHIELD v3.1.0 ---")
    try:
        metrics = evaluate_performance()
        print("\n[DEVELOPER CONSOLE] BASELINE MODEL PERFORMANCE:")
        print(f" > Accuracy:  {metrics['accuracy']*100:.2f}%")
        print(f" > Precision: {metrics['precision']*100:.2f}%")
        print(f" > Recall:    {metrics['recall']*100:.2f}%")
        print(f" > F1-Score:  {metrics['f1']*100:.2f}%")
        print(f" > Engine Status: {metrics['status'].upper()}")
    except Exception as e:
        print(f"\n[WARNING] Performance Metrics Offline: {e}")
        print(" > Engine Status: ACTIVE (Benchmarking skipped)")
    
    print("\n > Legitimate Parsing: ENABLED")
    print(" > MITRE ATT&CK Mapping: ACTIVE (Deterministic Overrides Enabled)")
    print(" > Deep Learning Inference: READY")
    print("-------------------------------------------\n")

# Enable CORS for the frontend dashboard
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def health_check():
    return {"status": "Cyber Shield Engine is Online", "version": "2.0.0-Legit"}

@app.post("/upload-log")
async def upload_log(file: UploadFile = File(...)):
    """Receives system or network log files from the frontend dashboard."""
    
    # 1. Read the uploaded file
    content = await file.read()

    generated_xml_path = None
    if file.filename and file.filename.lower().endswith('.evtx'):
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        generated_xml_path = export_evtx_to_xml(content, file.filename, project_root)
    
    # 2. Extract relevant data and features strictly through the Parsing Engine
    features = extract_features(content, file.filename)
    
    if features.empty:
        response = {
            "error": "No recognizable Event IDs or Data found. Please ensure you are uploading a valid .evtx binary or a Windows Event Viewer XML/CSV export.",
            "filename": file.filename,
            "alerts": []
        }
        if generated_xml_path:
            response["generated_xml_file"] = os.path.basename(generated_xml_path)
            response["generated_xml_path"] = generated_xml_path
            response["hint"] = "EVTX was converted to XML, but no ML features were extracted from raw upload. Try uploading the generated XML file for analysis."
        return response
    
    # 4. Generate ML Pipeline Predictions
    raw_predictions_list = inference_engine.predict(features)
    
    # 5. Map the mathematical outputs into actionable MITRE ATT&CK SOC alerts
    alerts = []
    if raw_predictions_list:
        print(f"\n[ENGINE] Processing {len(raw_predictions_list)} prediction windows:")
        for raw_pred in raw_predictions_list:
            soc_alert = analyze_threat(raw_pred)
            print(f" > EventID: {raw_pred.get('event_id')} | Pred Class: {raw_pred.get('predicted_class_id')} | Threat: {soc_alert.get('threat_type')}")
            # Only add to alerts if it is not a 'Safe' event
            if soc_alert.get("severity") != "Safe":
                alerts.append(soc_alert)
            
    response = {
        "filename": file.filename, 
        "status": "Log processed successfully!", 
        "features_extracted": len(features),
        "alerts": alerts
    }
    if generated_xml_path:
        response["generated_xml_file"] = os.path.basename(generated_xml_path)
        response["generated_xml_path"] = generated_xml_path
    return response


@app.post("/convert-evtx")
async def convert_evtx(file: UploadFile = File(...)):
    """Converts an uploaded .evtx file into a simplified XML file without running inference."""
    if not file.filename or not file.filename.lower().endswith('.evtx'):
        return {
            "error": "Please upload a valid .evtx file for conversion."
        }

    content = await file.read()
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    generated_xml_path = export_evtx_to_xml(content, file.filename, project_root)

    if not generated_xml_path:
        return {
            "error": "Conversion failed. Ensure the EVTX file is valid and python-evtx is installed."
        }

    generated_xml_file = os.path.basename(generated_xml_path)
    return {
        "status": "EVTX converted successfully.",
        "source_file": file.filename,
        "generated_xml_file": generated_xml_file,
        "generated_xml_path": generated_xml_path,
        "download_url": f"http://127.0.0.1:8888/download-generated-xml?filename={generated_xml_file}"
    }


@app.get("/download-generated-xml")
async def download_generated_xml(filename: str = Query(..., min_length=1)):
    """Download a generated XML file by its basename."""
    safe_name = os.path.basename(filename)
    if not safe_name.lower().endswith('.xml'):
        return {"error": "Only .xml files can be downloaded from this endpoint."}

    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    file_path = os.path.abspath(os.path.join(project_root, safe_name))

    # Guard against path traversal.
    if os.path.commonpath([project_root, file_path]) != project_root:
        return {"error": "Invalid file path."}

    if not os.path.exists(file_path):
        return {"error": f"File not found: {safe_name}"}

    return FileResponse(
        file_path,
        media_type='application/xml',
        filename=safe_name,
    )
