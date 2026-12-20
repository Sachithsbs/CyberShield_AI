import sys
import os
sys.path.append(os.path.abspath('backend'))
sys.path.append(os.path.abspath('ml_pipeline'))

from log_parser import extract_features

# Mock XML data based on user screenshot
mock_xml = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4624</EventID>
  </System>
  <EventData>
    <Data Name="IpAddress">192.168.2.21</Data>
    <Data Name="IpPort">38027</Data>
  </EventData>
</Event>
"""

features = extract_features(mock_xml.encode(), "test.xml")
print("Features extracted:\n", features)

if not features.empty:
    remote_val = features.iloc[0]['IsRemote']
    print(f"IsRemote detected: {remote_val}")
    if remote_val == 1:
        print("SUCCESS: Remote IP correctly identified.")
    else:
        print("FAILURE: Remote IP not identified.")
else:
    print("FAILURE: No features extracted.")
