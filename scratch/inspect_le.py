import pickle

with open("label_encoder.pkl", "rb") as f:
    le = pickle.load(f)
print("label_encoder contents:", le)
