import pickle
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
import os

assets_dir = r"c:\Users\lenovo\Downloads\ideathon26\app\src\main\assets"
target_opset = {'': 12, 'ai.onnx.ml': 3}

with open(os.path.join(assets_dir, "phishing_detector.pkl"), "rb") as f:
    model = pickle.load(f)

# Export to ONNX
print("Exporting phishing_detector.onnx...")
onx = convert_sklearn(
    model, 
    initial_types=[('input', FloatTensorType([None, model.n_features_in_]))],
    options={'zipmap': False},
    target_opset=target_opset
)
with open(os.path.join(assets_dir, "phishing_detector.onnx"), "wb") as f:
    f.write(onx.SerializeToString())
print("phishing_detector.onnx SUCCESS!")
