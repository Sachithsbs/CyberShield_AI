import pandas as pd
import io
import numpy as np
import xml.etree.ElementTree as ET
import re
import tempfile
import os

# Try to import evtx for binary support
try:
    from Evtx.Evtx import Evtx
    EVTX_SUPPORT = True
except ImportError:
    EVTX_SUPPORT = False

def extract_features(raw_bytes: bytes, filename: str) -> pd.DataFrame:
    """
    Parses Windows Event Viewer logs (.evtx, .xml, .csv, .json).
    Extracts 'Event ID', 'IsRemote', and 'LogonType'.
    """
    print(f"--- Starting extraction for file: {filename} ({len(raw_bytes)} bytes) ---")
    event_ids = []
    is_remote = []
    logon_types = []
    
    # helper to process XML strings
    def process_xml_content(xml_str):
        # Simple Regex for Speed & Robustness
        eid = None
        eid_match = re.search(r'<(?:[a-zA-Z0-9]+:)?EventID.*?>(.*?)</', xml_str)
        if eid_match:
            try:
                eid = int(eid_match.group(1).strip())
            except Exception:
                eid = None

        remote = 0
        lt = 0

        # Extract IpAddress and LogonType
        ip_match = re.search(r'Name=["\']IpAddress["\']>(.*?)<', xml_str)
        if ip_match:
            ip_text = ip_match.group(1).strip()
            if ip_text and ip_text not in ('-', '', '127.0.0.1', '::1', '0.0.0.0'):
                remote = 1

        lt_match = re.search(r'Name=["\']LogonType["\']>(.*?)<', xml_str)
        if lt_match:
            lt_text = lt_match.group(1).strip()
            try:
                lt = int(lt_text)
            except Exception:
                # Keep default logon type for non-numeric values.
                lt = 0

        if eid is None:
            try:
                root = ET.fromstring(xml_str)
                for node in root.iter():
                    tag_name = node.tag.split('}')[-1] if '}' in node.tag else node.tag
                    if tag_name == 'EventID' and node.text:
                        try:
                            eid = int(node.text.strip())
                        except Exception:
                            pass
                        break

                for node in root.iter():
                    tag_name = node.tag.split('}')[-1] if '}' in node.tag else node.tag
                    if tag_name != 'Data':
                        continue
                    key = (node.attrib.get('Name') or '').strip().lower()
                    value = (node.text or '').strip()

                    if key == 'ipaddress' and value and value not in ('-', '', '127.0.0.1', '::1', '0.0.0.0'):
                        remote = 1
                    elif key == 'logontype' and value:
                        try:
                            lt = int(value)
                        except Exception:
                            lt = 0
            except Exception:
                pass

        return eid, remote, lt

    # 1. Handle JSON (Mordor-style)
    if filename.lower().endswith(".json"):
        import json
        try:
            data = json.loads(raw_bytes)
            if not isinstance(data, list): data = [data]
            for entry in data:
                eid = entry.get('EventID') or entry.get('event_id')
                if eid:
                    event_ids.append(int(eid))
                    ip = entry.get('IpAddress') or entry.get('SourceIp') or '-'
                    is_remote.append(1 if ip not in ('-', '', '127.0.0.1', '0.0.0.0') else 0)
                    logon_types.append(int(entry.get('LogonType') or entry.get('logon_type') or 0))
        except Exception as e: print(f"JSON Error: {e}")

    # 2. Handle Binary .evtx
    elif filename.lower().endswith(".evtx"):
        if not EVTX_SUPPORT:
            print("Error: python-evtx not installed.")
        else:
            try:
                with tempfile.NamedTemporaryFile(delete=False, suffix=".evtx") as tmp:
                    tmp.write(raw_bytes)
                    tmp_path = tmp.name
                
                with Evtx(tmp_path) as log:
                    for record in log.records():
                        eid, remote, lt = process_xml_content(record.xml())
                        if eid is not None:
                            event_ids.append(eid); is_remote.append(remote); logon_types.append(lt)
                os.unlink(tmp_path)
            except Exception as e: print(f"EVTX Error: {e}")

    # 3. Handle XML
    elif filename.lower().endswith(".xml"):
        try:
            content = raw_bytes.decode('utf-8', errors='ignore')
            event_blocks = re.findall(r'<Event.*?>.*?</Event>', content, re.DOTALL)
            for block in event_blocks:
                eid, remote, lt = process_xml_content(block)
                if eid is not None:
                    event_ids.append(eid); is_remote.append(remote); logon_types.append(lt)
        except Exception as e: print(f"XML Error: {e}")

    # 4. Handle CSV
    elif filename.lower().endswith(".csv"):
        try:
            df_raw = pd.read_csv(io.BytesIO(raw_bytes))
            eid_col = next((c for c in ['Event ID', 'EventID', 'Id'] if c in df_raw.columns), None)
            if eid_col:
                for _, row in df_raw.iterrows():
                    eid = int(row[eid_col])
                    row_text = str(row.to_dict())
                    remote = 1 if re.search(r'IpAddress["\s:]+(?!127|0|::|localhost)[0-9\.\:]+', row_text) else 0
                    lt_match = re.search(r'LogonType["\s:]+(\d+)', row_text)
                    lt = int(lt_match.group(1)) if lt_match else 0
                    event_ids.append(eid); is_remote.append(remote); logon_types.append(lt)
        except Exception as e: print(f"CSV Error: {e}")

    if not event_ids:
        print("No events found.")
        return pd.DataFrame()

    # Scale and Return
    features = pd.DataFrame({
        'Event ID': event_ids,
        'IsRemote': is_remote,
        'LogonType': logon_types
    })
    features['Event ID'] = (features['Event ID'] - 4600) / 1000.0
    return features
