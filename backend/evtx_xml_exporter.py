import os
import re
import tempfile
from datetime import datetime, timezone
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


try:
    from Evtx.Evtx import Evtx
    EVTX_SUPPORT = True
except ImportError:
    EVTX_SUPPORT = False


def _extract_basic_fields(xml_str):
    """Extract only the fields currently used by the parser/tests."""
    eid = None
    event_match = re.search(r'<(?:[a-zA-Z0-9]+:)?EventID.*?>(.*?)</', xml_str)
    if event_match:
        try:
            eid = int(event_match.group(1).strip())
        except Exception:
            eid = None

    logon_type = "0"
    logon_match = re.search(r'Name=["\']LogonType["\']>(.*?)<', xml_str)
    if logon_match:
        value = logon_match.group(1).strip()
        if value:
            logon_type = value

    ip_address = "-"
    ip_match = re.search(r'Name=["\']IpAddress["\']>(.*?)<', xml_str)
    if ip_match:
        value = ip_match.group(1).strip()
        if value:
            ip_address = value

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
                if key == 'logontype' and value:
                    logon_type = value
                elif key == 'ipaddress' and value:
                    ip_address = value
        except Exception:
            pass

    return eid, logon_type, ip_address


def export_evtx_to_xml(raw_bytes, original_filename, output_dir):
    """
    Convert uploaded EVTX bytes into a simplified XML file in the project sample style.

    Returns absolute output path on success, else None.
    """
    if not original_filename.lower().endswith(".evtx"):
        return None

    if not EVTX_SUPPORT:
        print("[WARNING] python-evtx is not installed; skipping EVTX XML export.")
        return None

    safe_base = os.path.splitext(os.path.basename(original_filename))[0]
    safe_base = re.sub(r"[^a-zA-Z0-9._-]", "_", safe_base) or "uploaded_log"
    out_name = f"{safe_base}_generated.xml"
    out_path = os.path.abspath(os.path.join(output_dir, out_name))

    tmp_path = None
    events = []
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".evtx") as tmp:
            tmp.write(raw_bytes)
            tmp_path = tmp.name

        with Evtx(tmp_path) as log:
            for record in log.records():
                eid, logon_type, ip_address = _extract_basic_fields(record.xml())
                if eid is None:
                    continue

                event_xml = (
                    "  <Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\n"
                    "    <System>\n"
                    "      <EventID>{eid}</EventID>\n"
                    "      <TimeCreated SystemTime=\"{time}\" />\n"
                    "      <Channel>Security</Channel>\n"
                    "      <Computer>UPLOADED-EVTX</Computer>\n"
                    "    </System>\n"
                    "    <EventData>\n"
                    "      <Data Name=\"LogonType\">{logon_type}</Data>\n"
                    "      <Data Name=\"IpAddress\">{ip}</Data>\n"
                    "    </EventData>\n"
                    "  </Event>"
                ).format(
                    eid=eid,
                    time=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    logon_type=escape(str(logon_type)),
                    ip=escape(str(ip_address)),
                )
                events.append(event_xml)

        if not events:
            print("[WARNING] No valid events found in EVTX for XML export.")
            return None

        xml_content = "<Events>\n" + "\n".join(events) + "\n</Events>\n"
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(xml_content)

        return out_path
    except Exception as e:
        print(f"[WARNING] EVTX XML export failed: {e}")
        return None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except Exception:
                pass
