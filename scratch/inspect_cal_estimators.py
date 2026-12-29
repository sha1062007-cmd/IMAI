import pickle
import sys
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
print("cal_model properties:")
print("estimator:", getattr(cal_model, "estimator", None))
print("estimators_:", getattr(cal_model, "estimators_", None))
print("method:", getattr(cal_model, "method", None))
print("classes_:", getattr(cal_model, "classes_", None))
print("calibrated_classifiers_:", getattr(cal_model, "calibrated_classifiers_", None))

if getattr(cal_model, "calibrated_classifiers_", None) is not None:
    for idx, cc in enumerate(cal_model.calibrated_classifiers_):
        print(f"\nCalibrated Classifier {idx}:")
        print("  - base_estimator:", getattr(cc, "base_estimator", None))
        print("  - calibrators:", getattr(cc, "calibrators", None))
        print("  - type of calibrator:", [type(c) for c in getattr(cc, "calibrators", [])])
