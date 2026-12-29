import pickle
import sys
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
# Let's inspect options / attributes of base estimator
voting_clf = cal_model.estimator
print("VotingClassifier flatten_transform:", getattr(voting_clf, "flatten_transform", None))
print("VotingClassifier voting:", getattr(voting_clf, "voting", None))
print("VotingClassifier estimators:", getattr(voting_clf, "estimators", None))
print("Has transform method?", hasattr(voting_clf, "transform"))
