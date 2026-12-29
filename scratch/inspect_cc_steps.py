import pickle
import numpy as np
import os
import onnxruntime as ort

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)
scaled = cal_scaler.transform(test_inputs)

# Let's inspect soft voting predictions for first sample on each calibrated classifier
print("CalibratedClassifierCV predict_proba details:")
for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    v_probs = cc.estimator.predict_proba(scaled)
    # Calibrators: Isotonic Regression on each class
    print(f"Classifier {idx} raw soft voting predict_proba (Sample 0):", v_probs[0])
    
# ONNX Session predictions
model_sess = ort.InferenceSession(os.path.join(assets_dir, "calibrated_model.onnx"))
scaler_sess = ort.InferenceSession(os.path.join(assets_dir, "calibrated_scaler.onnx"))
onnx_scaled = scaler_sess.run(None, {'input': test_inputs})[0]
onnx_res = model_sess.run(None, {'input': onnx_scaled})

# Look at VotingClassifier ONNX subnodes
print("\nONNX Calibrated predictions (Sample 0):", onnx_res[1][0])
