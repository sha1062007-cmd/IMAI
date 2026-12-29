import pickle
import joblib
import numpy as np
import os
import json
import sys
import types

# 1. Mock stubs
zero_day_detector_module = types.ModuleType("zero_day_detector")
sys.modules["zero_day_detector"] = zero_day_detector_module
class ZeroDayDetector: pass
zero_day_detector_module.ZeroDayDetector = ZeroDayDetector

from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

print("Loading calibrated_model.pkl...")
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']
cal_anomaly = cal_data['anomaly_detector']
cal_whitelist = list(cal_data['whitelist'])

# Save whitelist JSON
with open(os.path.join(assets_dir, "whitelist.json"), "w") as f:
    json.dump(cal_whitelist, f, indent=4)

# Set model option to disable zipmap (so we get raw probability arrays)
options = {cal_model.__class__: {'zipmap': False}}

# Opset versions for sklearn-onnx
target_opset = {'': 12, 'ai.onnx.ml': 3}

# A. Convert CalibratedClassifierCV by bypassing the flatten_transform check on VotingClassifier
# (By converting the sub-models within VotingClassifier individually if needed, or by setting options)
print("Exporting calibrated_model.onnx...")
# The issue in VotingClassifier convert is "flatten_transform==True" which occurs in the soft voting converter.
# Let's try specifying options for VotingClassifier
voting_options = {
    cal_model.estimator.__class__: {'zipmap': False}
}

try:
    cal_onx = convert_sklearn(
        cal_model, 
        initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))],
        options={'zipmap': False},
        target_opset=target_opset
    )
    with open(os.path.join(assets_dir, "calibrated_model.onnx"), "wb") as f:
        f.write(cal_onx.SerializeToString())
    print("calibrated_model.onnx SUCCESS!")
except Exception as e:
    print("calibrated_model.onnx FAILED:", e)

# Export StandardScaler
print("Exporting calibrated_scaler.onnx...")
scaler_onx = convert_sklearn(cal_scaler, initial_types=[('input', FloatTensorType([None, cal_scaler.n_features_in_]))], target_opset=target_opset)
with open(os.path.join(assets_dir, "calibrated_scaler.onnx"), "wb") as f:
    f.write(scaler_onx.SerializeToString())

# Export Anomaly Detector (IsolationForest)
print("Exporting calibrated_anomaly.onnx...")
try:
    anomaly_onx = convert_sklearn(cal_anomaly, initial_types=[('input', FloatTensorType([None, cal_anomaly.n_features_in_]))], target_opset=target_opset)
    with open(os.path.join(assets_dir, "calibrated_anomaly.onnx"), "wb") as f:
        f.write(anomaly_onx.SerializeToString())
    print("calibrated_anomaly.onnx SUCCESS!")
except Exception as e:
    print("calibrated_anomaly.onnx FAILED:", e)

# -------------------------------------------------------------
# B. Convert zero_day_detector.pkl Components
# -------------------------------------------------------------
print("\nLoading zero_day_detector.pkl...")
with open(os.path.join(assets_dir, "zero_day_detector.pkl"), "rb") as f:
    zd_data = pickle.load(f)

zd_model = zd_data.model
zd_scaler = zd_data.scaler

print("zero_day_detector.pkl components loaded.")

print("Exporting zero_day_model.onnx...")
try:
    zd_model_onx = convert_sklearn(zd_model, initial_types=[('input', FloatTensorType([None, zd_model.n_features_in_]))], target_opset=target_opset)
    with open(os.path.join(assets_dir, "zero_day_model.onnx"), "wb") as f:
        f.write(zd_model_onx.SerializeToString())
    print("zero_day_model.onnx SUCCESS!")
except Exception as e:
    print("zero_day_model.onnx FAILED:", e)

print("Exporting zero_day_scaler.onnx...")
zd_scaler_onx = convert_sklearn(zd_scaler, initial_types=[('input', FloatTensorType([None, zd_scaler.n_features_in_]))], target_opset=target_opset)
with open(os.path.join(assets_dir, "zero_day_scaler.onnx"), "wb") as f:
    f.write(zd_scaler_onx.SerializeToString())

# -------------------------------------------------------------
# C. Validation Side-by-Side Verification
# -------------------------------------------------------------
print("\nPerforming Side-by-Side Verification for IsolationForest (zero_day)...")
import onnxruntime as ort

np.random.seed(42)
test_inputs = np.random.randn(5, zd_model.n_features_in_).astype(np.float32)

orig_scores = zd_model.score_samples(test_inputs)
orig_dec = zd_model.decision_function(test_inputs)

sess = ort.InferenceSession(os.path.join(assets_dir, "zero_day_model.onnx"))
onnx_res = sess.run(None, {'input': test_inputs})

print("\nScore Verification Table:")
print(f"{'Sample':<8} | {'Pickle score_samples':<22} | {'Pickle decision_fn':<18} | {'ONNX Output[1]':<18} | {'Difference':<10}")
print("-" * 88)
for i in range(5):
    p_score = orig_scores[i]
    p_dec = orig_dec[i]
    o_score = onnx_res[1][i] 
    diff = abs(p_score - o_score)
    print(f"{i:<8} | {p_score:<22.6f} | {p_dec:<18.6f} | {o_score:<18.6f} | {diff:<10.6f}")
