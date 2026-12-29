import pickle
import numpy as np
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
voting_clf = cal_model.calibrated_classifiers_[0].estimator

print("VotingClassifier weights:", getattr(voting_clf, "weights", None))
print("VotingClassifier voting:", getattr(voting_clf, "voting", None))
