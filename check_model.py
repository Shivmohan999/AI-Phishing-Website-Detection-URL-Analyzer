
import joblib

print("===== PHISHGUARD AI MODEL DETAILS =====")

data = joblib.load("phishing_model.pkl")

print("Main Object:", type(data).__name__)

if isinstance(data, dict):
    print("\nDictionary Keys:")
    for key, value in data.items():
        print("\nKey:", key)
        print("Value Type:", type(value).__name__)

        if hasattr(value, "n_features_in_"):
            print("Features:", value.n_features_in_)
            print("Algorithm:", type(value).__name__)

print("\nModel inspection completed!")

