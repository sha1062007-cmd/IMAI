import pickle
import numpy as np
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
calibrator = cal_model.calibrated_classifiers_[0].calibrators[0]
print("IsotonicRegression attributes:")
print([attr for attr in dir(calibrator) if not attr.startswith("__")])
