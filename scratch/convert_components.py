import pickle
import joblib
import numpy as np
import os
import json
import sys
import types

# 1. Inject zero_day_detector module stubs
zero_day_detector_module = types.ModuleType("zero_day_detector")
sys.modules["zero_day_detector"] = zero_day_detector_module
class ZeroDayDetector: pass
zero_day_detector_module.ZeroDayDetector = ZeroDayDetector

from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

# Setup output folders
assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
os.makedirs(assets_dir, exist_ok=True)

# -------------------------------------------------------------
# A. Convert calibrated_model.pkl Components
# -------------------------------------------------------------
print("Loading calibrated_model.pkl...")
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

# Extract components
cal_model = cal_data['model']
cal_scaler = cal_data['scaler']
cal_anomaly = cal_data['anomaly_detector']
cal_whitelist = list(cal_data['whitelist'])

print("calibrated_model.pkl components loaded.")
print(f"Whitelist contains {len(cal_whitelist)} elements.")

# Export whitelist to JSON
whitelist_path = os.path.join(assets_dir, "whitelist.json")
with open(whitelist_path, "w") as f:
    json.dump(cal_whitelist, f, indent=4)
print("Whitelist exported to whitelist.json.")

# Export CalibratedClassifierCV to ONNX
print("Exporting calibrated_model.onnx...")
cal_onx = convert_sklearn(cal_model, initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))], target_opset=12)
with open(os.path.join(assets_dir, "calibrated_model.onnx"), "wb") as f:
    f.write(cal_onx.SerializeToString())

# Export StandardScaler to ONNX
print("Exporting calibrated_scaler.onnx...")
scaler_onx = convert_sklearn(cal_scaler, initial_types=[('input', FloatTensorType([None, cal_scaler.n_features_in_]))], target_opset=12)
with open(os.path.join(assets_dir, "calibrated_scaler.onnx"), "wb") as f:
    f.write(scaler_onx.SerializeToString())

# Export Anomaly Detector (IsolationForest) to ONNX
print("Exporting calibrated_anomaly.onnx...")
anomaly_onx = convert_sklearn(cal_anomaly, initial_types=[('input', FloatTensorType([None, cal_anomaly.n_features_in_]))], target_opset=12)
with open(os.path.join(assets_dir, "calibrated_anomaly.onnx"), "wb") as f:
    f.write(anomaly_onx.SerializeToString())

# -------------------------------------------------------------
# B. Convert zero_day_detector.pkl Components
# -------------------------------------------------------------
print("\nLoading zero_day_detector.pkl...")
with open(os.path.join(assets_dir, "zero_day_detector.pkl"), "rb") as f:
    zd_data = pickle.load(f)

zd_model = zd_data.model
zd_scaler = zd_data.scaler

print("zero_day_detector.pkl components loaded.")

# Export zero_day IsolationForest to ONNX
print("Exporting zero_day_model.onnx...")
zd_model_onx = convert_sklearn(zd_model, initial_types=[('input', FloatTensorType([None, zd_model.n_features_in_]))], target_opset=12)
with open(os.path.join(assets_dir, "zero_day_model.onnx"), "wb") as f:
    f.write(zd_model_onx.SerializeToString())

# Export zero_day StandardScaler to ONNX
print("Exporting zero_day_scaler.onnx...")
zd_scaler_onx = convert_sklearn(zd_scaler, initial_types=[('input', FloatTensorType([None, zd_scaler.n_features_in_]))], target_opset=12)
with open(os.path.join(assets_dir, "zero_day_scaler.onnx"), "wb") as f:
    f.write(zd_scaler_onx.SerializeToString())

# -------------------------------------------------------------
# C. Validation Side-by-Side Verification
# -------------------------------------------------------------
print("\nPerforming Side-by-Side Verification for IsolationForest (zero_day)...")
import onnxruntime as ort

# Generate 5 test samples (zero_day_detector uses 14 features)
np.random.seed(42)
test_inputs = np.random.randn(5, zd_model.n_features_in_).astype(np.float32)

# Original predictions
orig_scores = zd_model.score_samples(test_inputs)
orig_dec = zd_model.decision_function(test_inputs)

# ONNX Runtime predictions
sess = ort.InferenceSession(os.path.join(assets_dir, "zero_day_model.onnx"))
# skl2onnx outputs labels first, and scores/scores list second
onnx_res = sess.run(None, {'input': test_inputs})
# print output names to see what are the returned shapes
for idx, out in enumerate(sess.get_outputs()):
    print(f"ONNX Output {idx}: Name={out.name}, Shape={onnx_res[idx].shape if hasattr(onnx_res[idx], 'shape') else 'scalar'}")

# Print comparitive scores
print("\nScore Verification Table:")
print(f"{'Sample':<8} | {'Pickle score_samples':<22} | {'Pickle decision_fn':<18} | {'ONNX Output[1]':<18} | {'Difference':<10}")
print("-" * 88)
for i in range(5):
    p_score = orig_scores[i]
    p_dec = orig_dec[i]
    o_score = onnx_res[1][i] # ONNX score index is typically output 1
    diff = abs(p_score - o_score)
    print(f"{i:<8} | {p_score:<22.6f} | {p_dec:<18.6f} | {o_score:<18.6f} | {diff:<10.6f}")

print("\nAll conversions and verifications successfully generated!")
