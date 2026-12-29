import pickle
import numpy as np
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"

with open(os.path.join(assets_dir, "calibrated_model.pkl"), "rb") as f:
    cal_data = pickle.load(f)

cal_model = cal_data['model']
cal_scaler = cal_data['scaler']

np.random.seed(1337)
test_inputs = np.random.randn(15, cal_model.n_features_in_).astype(np.float32)
scaled = cal_scaler.transform(test_inputs)

print("Individual Calibrated Classifier Predictions (Sample 0):")
for idx, cc in enumerate(cal_model.calibrated_classifiers_):
    v_prob = cc.estimator.predict_proba(scaled)[:, 1]
    # Calibrated probability output
    cal_prob = cc.predict_proba(scaled)[:, 1]
    print(f"  - Classifier {idx}: raw VotingClassifier prob={v_prob[0]:.6f}, calibrated prob={cal_prob[0]:.6f}")

print("\nEnsemble average of calibrated probabilities:")
avg_prob = np.mean([cc.predict_proba(scaled)[:, 1] for cc in cal_model.calibrated_classifiers_], axis=0)
print("Sample 0 average:", avg_prob[0])
print("Final CalibratedClassifierCV predict_proba (Sample 0):", cal_model.predict_proba(scaled)[0])
