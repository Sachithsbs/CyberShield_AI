import sys
import os
sys.path.append(os.path.abspath('backend'))
sys.path.append(os.path.abspath('ml_pipeline'))

from log_parser import extract_features
from inference import inference_engine

with open("data/cicids_train_sample.csv", "rb") as f:
    content = f.read()

features = extract_features(content, "cicids_train_sample.csv")
print("Features extracted:", len(features))

try:
    results = inference_engine.predict(features)
    print("Inference success! Results:", len(results))
except Exception as e:
    import traceback
    traceback.print_exc()
