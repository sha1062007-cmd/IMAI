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

from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
target_opset = {'': 12, 'ai.onnx.ml': 3}

# Convert each cc.estimator individually with flatten_transform = False
print("Converting and checking individual VotingClassifier estimators...")
for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    cc.estimator.flatten_transform = False
    v_onx = convert_sklearn(cc.estimator, initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))], options={'zipmap': False}, target_opset=target_opset)
    v_path = f"voting_cc_{idx}.onnx"
    with open(v_path, "wb") as f:
        f.write(v_onx.SerializeToString())
    
    v_sess = ort.InferenceSession(v_path)
    v_res = v_sess.run(None, {'input': scaled})
    
    p_prob = cc.estimator.predict_proba(scaled)[:, 1]
    o_prob = v_res[1][:, 1]
    
    # Check max difference
    max_diff = np.max(np.abs(p_prob - o_prob))
    print(f"VotingClassifier {idx}: ONNX Export SUCCESS! Max Diff (Pickle vs ONNX) = {max_diff:.8f}")
