# Performance Report: DISTILBERT_SMS

## Core Metrics

| Metric | Value |
|---|---|
| Accuracy | 0.9800 |
| Precision | 0.9048 |
| Recall | 0.9500 |
| F1-Score | 0.9268 |
| ROC AUC | 0.9981 |

## Confusion Matrix

| | Predicted Negative | Predicted Positive |
|---|---|---|
| **Actual Negative** | 128 (TN) | 2 (FP) |
| **Actual Positive** | 1 (FN) | 19 (TP) |

## Classification Details

```
              precision    recall  f1-score   support

           0       0.99      0.98      0.99       130
           1       0.90      0.95      0.93        20

    accuracy                           0.98       150
   macro avg       0.95      0.97      0.96       150
weighted avg       0.98      0.98      0.98       150

```
