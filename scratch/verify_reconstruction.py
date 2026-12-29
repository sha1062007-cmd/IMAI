import pickle
import numpy as np
import os
import json
import sys
import types
import onnxruntime as ort

# Setup zero_day_detector dummy module
zero_day_detector_module = types.ModuleType("zero_day_detector")
sys.modules["zero_day_detector"] = zero_day_detector_module
class ZeroDayDetector: pass
zero_day_detector_module.ZeroDayDetector = ZeroDayDetector

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

# We can bypass the CalibratedClassifierCV ONNX issues completely!
# Since CalibratedClassifierCV is just a list of calibrated estimators (calibrated_classifiers_),
# and each calibrator runs IsotonicRegression on the soft VotingClassifier prediction outputs,
# let's write a script that converts the three VotingClassifier models to individual ONNX files,
# saves the IsotonicRegression coordinates (X and y mappings) as JSON arrays,
# and does the calibration math directly!
#
# Let's inspect if this is extremely simple to do:
# CalibratedClassifierCV predict_proba = mean( [calibrator.predict(clf.predict_proba(X)) for clf, calibrator in calibrated_classifiers_] )
# Let's verify this mathematically in Python:

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)
scaled = cal_scaler.transform(test_inputs)

print("Verifying mathematical equivalence:")
# 1. Scikit-learn predictions
expected_probs = cal_model.predict_proba(scaled)[:, 1]

# 2. Reconstructed predictions
reconstructed = []
for cc in cal_model.calibrated_classifiers_:
    # cc.estimator is a VotingClassifier
    v_prob = cc.estimator.predict_proba(scaled)[:, 1]
    # IsotonicRegression prediction:
    calibrator = cc.calibrators[0]
    cal_prob = calibrator.predict(v_prob)
    reconstructed.append(cal_prob)

reconstructed_mean = np.mean(reconstructed, axis=0)

print("\nValidation Table:")
print(f"{'Sample':<8} | {'Scikit-learn':<12} | {'Reconstructed':<12} | {'Difference':<10}")
print("-" * 55)
for i in range(5):
    diff = abs(expected_probs[i] - reconstructed_mean[i])
    print(f"{i:<8} | {expected_probs[i]:<12.6f} | {reconstructed_mean[i]:<12.6f} | {diff:<10.6f}")
