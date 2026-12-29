import pickle
import numpy as np
import os
import json

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']

# Let's extract the isotonic regression coordinate tables for all 3 classifiers
isotonic_data = []
for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    calibrator = cc.calibrators[0]
    # In scikit-learn, IsotonicRegression stores X_ and y_ coordinates mapping the step function
    X_val = calibrator.X_.tolist()
    y_val = calibrator.y_.tolist()
    isotonic_data.append({
        "X": X_val,
        "y": y_val,
        "X_min": float(calibrator.X_min_),
        "X_max": float(calibrator.X_max_)
    })

# Save coordinates as a JSON file
with open(os.path.join(assets_dir, "calibrated_isotonic.json"), "w") as f:
    json.dump(isotonic_data, f, indent=4)
print("Saved isotonic coordinate tables to calibrated_isotonic.json successfully!")
print("Classifier 0 table points count:", len(isotonic_data[0]['X']))
print("Classifier 1 table points count:", len(isotonic_data[1]['X']))
print("Classifier 2 table points count:", len(isotonic_data[2]['X']))
