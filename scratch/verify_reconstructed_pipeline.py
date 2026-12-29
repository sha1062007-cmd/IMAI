import pickle
import numpy as np
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

# Load threshold mappings
import json
with open(os.path.join(assets_dir, "calibrated_isotonic.json"), "r") as f:
    isotonic_tables = json.load(f)

def run_isotonic_predict(x_val, table):
    X = table['X']
    y = table['y']
    x_min = table['X_min']
    x_max = table['X_max']
    
    # IsotonicRegression clipping behavior:
    if x_val <= x_min:
        return y[0]
    if x_val >= x_max:
        return y[-1]
        
    # Linear interpolation
    return float(np.interp(x_val, X, y))

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)
scaled = cal_scaler.transform(test_inputs)

# 1. Scikit-learn predictions
expected_probs = cal_model.predict_proba(scaled)[:, 1]

# 2. Reconstructed predictions using raw VotingClassifier predictions + manual Isotonic interpolation
import onnxruntime as ort
reconstructed = []
for idx in range(3):
    v_sess = ort.InferenceSession(f"voting_cc_{idx}.onnx")
    v_res = v_sess.run(None, {'input': scaled})
    # probability of class 1 (column 1)
    v_prob = v_res[1][:, 1]
    
    # Run manual Isotonic interpolation
    calibrated = [run_isotonic_predict(p, isotonic_tables[idx]) for p in v_prob]
    reconstructed.append(calibrated)

reconstructed_mean = np.mean(reconstructed, axis=0)

# Verification Table
print("\nReconstructed Kotlin-Style Pipeline Probability Verification Table:")
print(f"{'Sample':<8} | {'Pickle Prob':<18} | {'Recon Prob':<18} | {'Difference':<10} | {'Status':<6}")
print("-" * 72)
failures = 0
for i in range(15):
    p_prob = expected_probs[i]
    r_prob = reconstructed_mean[i]
    diff = abs(p_prob - r_prob)
    status = "PASS" if diff <= 0.01 else "FAIL"
    if status == "FAIL":
        failures += 1
    print(f"{i:<8} | {p_prob:<18.6f} | {r_prob:<18.6f} | {diff:<10.6f} | {status:<6}")

print(f"\nVerification completed with {failures} failures.")
