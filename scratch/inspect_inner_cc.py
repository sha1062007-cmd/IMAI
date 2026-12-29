import pickle
import sys
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']

for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    print(f"\nCalibrated Classifier {idx}:")
    print("  - estimator class:", cc.estimator.__class__)
    print("  - calibrators classes:", [c.__class__ for c in cc.calibrators])
    # Let's inspect properties of cc.estimator
    if hasattr(cc.estimator, "estimators_"):
        print("  - inner estimators inside cc.estimator:", [e.__class__ for e in cc.estimator.estimators_])
        print("  - transform method exists?", hasattr(cc.estimator, "transform"))
        print("  - flatten_transform value:", getattr(cc.estimator, "flatten_transform", None))
