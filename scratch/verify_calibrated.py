import pickle
import numpy as np
import os
import onnxruntime as ort

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

print("Loading calibrated_model.pkl...")
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

# Disable flatten_transform on VotingClassifier components (matching exported ONNX state)
cal_model.estimator.flatten_transform = False
for cc in cal_model.calibrated_classifiers_:
    cc.estimator.flatten_transform = False

# Generate 15 random test samples (14 features)
np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)

# 1. Pickle pipeline prediction
pickle_scaled = cal_scaler.transform(test_inputs)
pickle_probs = cal_model.predict_proba(pickle_scaled)[:, 1] # Probability of phishing (class 1)

# 2. ONNX pipeline prediction
scaler_sess = ort.InferenceSession(os.path.join(assets_dir, "calibrated_scaler.onnx"))
model_sess = ort.InferenceSession(os.path.join(assets_dir, "calibrated_model.onnx"))

# Scale via ONNX
onnx_scaled = scaler_sess.run(None, {'input': test_inputs})[0]

# Predict via ONNX CalibratedClassifierCV
onnx_res = model_sess.run(None, {'input': onnx_scaled})

# Print outputs details to understand shapes
print("\nONNX Calibrated Model Outputs:")
for idx, out in enumerate(model_sess.get_outputs()):
    print(f"Output {idx}: Name={out.name}, Shape={onnx_res[idx].shape if hasattr(onnx_res[idx], 'shape') else 'scalar'}, Type={type(onnx_res[idx])}")

# Verify probabilities
print("\nSide-by-Side Calibrated Probability Verification Table:")
print(f"{'Sample':<8} | {'Pickle Prob':<18} | {'ONNX Prob':<18} | {'Difference':<10} | {'Status':<6}")
print("-" * 72)
failures = 0
for i in range(15):
    p_prob = pickle_probs[i]
    # Check if ONNX returns label dict-maps or simple Float arrays (zipmap=False yields simple float arrays)
    # Output 1 is typically the array of probabilities shape [batch_size, num_classes]
    o_prob = onnx_res[1][i][1] 
    diff = abs(p_prob - o_prob)
    status = "PASS" if diff <= 0.01 else "FAIL"
    if status == "FAIL":
        failures += 1
    print(f"{i:<8} | {p_prob:<18.6f} | {o_prob:<18.6f} | {diff:<10.6f} | {status:<6}")

print(f"\nVerification completed with {failures} failures.")
