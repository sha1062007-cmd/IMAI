import pickle
from onnxmltools import convert_xgboost
from onnxmltools.convert.common.data_types import FloatTensorType

print("Loading url_detector.pkl...")
with open("url_detector.pkl", "rb") as f:
    model = pickle.load(f)

# The XGBoost booster expects default feature naming conventions ('f0', 'f1', ..., 'f13') 
# rather than custom string names during export. Let's rename feature names to default names.
booster = model.get_booster()
num_features = len(booster.feature_names) if booster.feature_names else booster.num_features()
print(f"Original feature names: {booster.feature_names}")

# Rename booster feature names
booster.feature_names = [f"f{i}" for i in range(num_features)]
print(f"Renamed feature names for export: {booster.feature_names}")

initial_type = [('input', FloatTensorType([None, num_features]))]

try:
    print("Converting XGBoost model to ONNX...")
    onnx_model = convert_xgboost(model, initial_types=initial_type, target_opset=12)
    
    with open("url_detector.onnx", "wb") as f:
        f.write(onnx_model.SerializeToString())
    print("SUCCESS: Converted XGBoost model to url_detector.onnx!")
except Exception as e:
    print("XGBoost conversion failed:", e)
