import pickle
import numpy as np
import os
import onnxruntime as ort

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

# Let's inspect the fitted state on the pickle model
# How does prediction look before setting flatten_transform to False?
# Note: we altered it in memory in the earlier runs! Let's check a fresh unpickled state.
print("Fresh loaded calibrated_model.pkl properties:")
voting_clf = cal_model.estimator
print("VotingClassifier flatten_transform:", getattr(voting_clf, "flatten_transform", None))

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)

scaled = cal_scaler.transform(test_inputs)
probs_default = cal_model.predict_proba(scaled)[:, 1]

# Now set flatten_transform = False and get probabilities
voting_clf.flatten_transform = False
for cc in cal_model.calibrated_classifiers_:
    cc.estimator.flatten_transform = False
probs_modified = cal_model.predict_proba(scaled)[:, 1]

print("\nComparing predictions:")
for i in range(5):
    print(f"Sample {i}: Default Pickle Prob={probs_default[i]:.6f}, Modified Pickle Prob={probs_modified[i]:.6f}")
