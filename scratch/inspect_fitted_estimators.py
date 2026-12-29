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

print("Fitted Estimators in VotingClassifier (Sample 0):")
# Fitted sub-estimators are stored inside estimators_ (with underscore)
for est in voting_clf.estimators_:
    print(f"  - {est.__class__.__name__} predict_proba:", est.predict_proba(scaled)[0])
    
# Let's convert them to ONNX
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
target_opset = {'': 12, 'ai.onnx.ml': 3}

# Convert RF
rf_onx = convert_sklearn(voting_clf.estimators_[0], initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))], options={'zipmap': False}, target_opset=target_opset)
with open("rf_test.onnx", "wb") as f:
    f.write(rf_onx.SerializeToString())
rf_sess = ort.InferenceSession("rf_test.onnx")
rf_res = rf_sess.run(None, {'input': scaled})
print("ONNX RF predictions (Sample 0):", rf_res[1][0])

# Convert SVM
svm_onx = convert_sklearn(voting_clf.estimators_[1], initial_types=[('input', FloatTensorType([None, cal_model.n_features_in_]))], options={'zipmap': False}, target_opset=target_opset)
with open("svm_test.onnx", "wb") as f:
    f.write(svm_onx.SerializeToString())
svm_sess = ort.InferenceSession("svm_test.onnx")
svm_res = svm_sess.run(None, {'input': scaled})
print("ONNX SVM predictions (Sample 0):", svm_res[1][0])
