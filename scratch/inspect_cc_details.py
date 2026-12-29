import pickle
import sys
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
voting_clf = cal_model.estimator

print("estimators_ (fitted):", getattr(voting_clf, "estimators_", None))
# Let's inspect the underlying calibrated classifiers details
for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    print(f"\nCalibrated Classifier {idx}:")
    print("  - base_estimator:", getattr(cc, "base_estimator", None))
    # If base_estimator is None, it calibrates the fitted estimator passed to it
    # What is the actual fitted estimator inside cc?
    # In older sklearn, it might be in cc.estimator or similar
    print("  - dir of cc:", [attr for attr in dir(cc) if not attr.startswith("__")])
    # Let's see how predict_proba is implemented in scikit-learn CalibratedClassifierCV
