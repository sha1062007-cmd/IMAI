import pickle
import numpy as np
import os
import onnxruntime as ort

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

voting_clf = cal_model.calibrated_classifiers_[0].estimator

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)
scaled = cal_scaler.transform(test_inputs)

# Set flatten_transform to False and export VotingClassifier
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
target_opset = {'': 12, 'ai.onnx.ml': 3}

voting_clf.flatten_transform = False
try:
    v_onx = convert_sklearn(voting_clf, initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))], options={'zipmap': False}, target_opset=target_opset)
    with open("voting_test.onnx", "wb") as f:
        f.write(v_onx.SerializeToString())
    v_sess = ort.InferenceSession("voting_test.onnx")
    v_res = v_sess.run(None, {'input': scaled})
    print("VotingClassifier ONNX SUCCESS! Sample 0 prediction:", v_res[1][0])
except Exception as e:
    print("VotingClassifier ONNX FAILED:", e)
