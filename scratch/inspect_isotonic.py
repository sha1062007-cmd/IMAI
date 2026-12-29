import pickle
import numpy as np
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']

for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    print(f"\nCalibrated Classifier {idx}:")
    # Calibrators: Isotonic Regression on class 1
    calibrator = cc.calibrators[0]
    print("  - calibrator type:", type(calibrator))
    print("  - X_min_:", getattr(calibrator, "X_min_", None))
    print("  - X_max_:", getattr(calibrator, "X_max_", None))
    print("  - f_:", getattr(calibrator, "f_", None))
