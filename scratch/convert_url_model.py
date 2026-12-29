import pickle
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import StringTensorType
import onnx

print("Loading url_detector.pkl...")
with open("url_detector.pkl", "rb") as f:
    model_data = pickle.load(f)

# If it's a dict containing vectorizer and classifier, or a Pipeline
print("Model loaded. Type:", type(model_data))

# Let's inspect the model contents
if isinstance(model_data, dict):
    print("Keys inside pickle:", model_data.keys())
    classifier = model_data.get('classifier') or model_data.get('model')
    vectorizer = model_data.get('vectorizer')
else:
    # It might be a scikit-learn Pipeline directly
    classifier = model_data
    vectorizer = None

# If it is a pipeline, we convert it directly
initial_type = [('input_sentence', StringTensorType([None, 1]))]
try:
    onnx_model = convert_sklearn(classifier, initial_types=initial_type, target_opset=12)
    with open("url_detector.onnx", "wb") as f:
        f.write(onnx_model.SerializeToString())
    print("SUCCESS: Converted model directly to url_detector.onnx!")
except Exception as e:
    print("Direct conversion failed, trying component conversion:", e)
    if vectorizer is not None and classifier is not None:
        try:
            # Let's pipeline them together manually for ONNX export
            from sklearn.pipeline import Pipeline
            full_pipeline = Pipeline([
                ('vectorizer', vectorizer),
                ('classifier', classifier)
            ])
            onnx_model = convert_sklearn(full_pipeline, initial_types=initial_type, target_opset=12)
            with open("url_detector.onnx", "wb") as f:
                f.write(onnx_model.SerializeToString())
            print("SUCCESS: Converted composite pipeline to url_detector.onnx!")
        except Exception as ex:
            print("Composite pipeline conversion failed:", ex)
