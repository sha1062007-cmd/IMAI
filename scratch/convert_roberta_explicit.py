import torch
from transformers import RobertaForSequenceClassification, RobertaTokenizer, RobertaConfig
import os

model_path = r"c:\Users\lenovo\Downloads\ideathon26\roberta-20260801T032009Z-1-001\roberta"
output_onnx_path = r"c:\Users\lenovo\Downloads\ideathon26\roberta_spam.onnx"

print("Loading RoBERTa configuration and model weights explicitly...")
# Instantiate a RobertaConfig matching the checkpoint's custom shapes
config = RobertaConfig.from_pretrained(
    model_path,
    max_position_embeddings=514,
    type_vocab_size=1
)

tokenizer = RobertaTokenizer.from_pretrained(model_path)
model = RobertaForSequenceClassification.from_pretrained(model_path, config=config)
model.eval()

# Sample input text for tracing
dummy_text = "Free entry in a weekly competition to win cash prizes! Reply or click link now"
inputs = tokenizer(dummy_text, return_tensors="pt", padding=True, truncation=True, max_length=60)

input_ids = inputs["input_ids"]
attention_mask = inputs["attention_mask"]

print("Exporting RoBERTa model to ONNX...")
torch.onnx.export(
    model,
    (input_ids, attention_mask),
    output_onnx_path,
    input_names=["input_ids", "attention_mask"],
    output_names=["logits"],
    dynamic_axes={
        "input_ids": {0: "batch_size", 1: "sequence_length"},
        "attention_mask": {0: "batch_size", 1: "sequence_length"},
        "logits": {0: "batch_size"}
    },
    opset_version=12
)

print(f"SUCCESS: Exported RoBERTa to {output_onnx_path}!")
