import requests
import sys

try:
    with open("data/cicids_train_sample.csv", "rb") as f:
        files = {"file": f}
        r = requests.post("http://localhost:8000/upload-log", files=files)
        print("Status Code:", r.status_code)
        try:
            print("Response:", r.json())
        except:
            print("Raw Response:", r.text)
except Exception as e:
    print("Request failed:", e)
