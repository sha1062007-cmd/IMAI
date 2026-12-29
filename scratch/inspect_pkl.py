import pickle

try:
    with open("label_encoder.pkl", "rb") as f:
        le = pickle.load(f)
    print("label_encoder.pkl details:")
    print("Type:", type(le))
    print("Attributes:", dir(le))
    if hasattr(le, "classes_"):
        print("Classes:", le.classes_)
except Exception as e:
    print("Failed to read label_encoder.pkl:", e)

try:
    with open("feature_pipeline.pkl", "rb") as f:
        fp = pickle.load(f)
    print("\nfeature_pipeline.pkl details:")
    print("Type:", type(fp))
    print("Attributes:", dir(fp))
except Exception as e:
    print("Failed to read feature_pipeline.pkl:", e)
