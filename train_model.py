import math
import re
import ipaddress
import joblib
import pandas as pd

from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

CSV_FILE = "url_features_100000_index_1_to_100000.csv"
MODEL_OUTPUT = "phishing_model.pkl"

FEATURES = [
    "url_length",
    "has_ip_address",
    "dot_count",
    "https_flag",
    "url_entropy",
    "token_count",
    "subdomain_count",
    "query_param_count",
    "tld_length",
    "path_length",
    "has_hyphen_in_domain",
    "number_of_digits",
    "tld_popularity",
    "suspicious_file_extension",
    "domain_name_length",
    "percentage_numeric_chars",
]


def normalize_url(url):
    value = str(url or "").strip()
    if not value:
        raise ValueError("URL cannot be empty")

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value

    parsed = urlparse(value)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Invalid HTTP/HTTPS URL")

    hostname = parsed.hostname.lower()
    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        raise ValueError("Invalid port in URL")

    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"

    userinfo = parsed.netloc.rsplit("@", 1)[0] + "@" if "@" in parsed.netloc else ""
    netloc = f"{userinfo}{hostname}{port}"
    return parsed._replace(scheme=parsed.scheme.lower(), netloc=netloc).geturl()


def calculate_entropy(text):
    if not text:
        return 0.0

    frequency = {}
    for char in text:
        frequency[char] = frequency.get(char, 0) + 1

    entropy = 0.0
    for count in frequency.values():
        probability = count / len(text)
        entropy -= probability * math.log2(probability)

    return entropy


def extract_features(url):
    original_url = normalize_url(url)
    parsed = urlparse(original_url)
    domain = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    try:
        ipaddress.ip_address(domain)
        has_ip_address = 1
    except ValueError:
        has_ip_address = 0

    url_length = len(original_url)
    dot_count = original_url.count(".")
    https_flag = 1 if parsed.scheme.lower() == "https" else 0
    url_entropy = calculate_entropy(original_url)

    tokens = [
        token for token in re.split(r"[^a-zA-Z0-9]+", original_url)
        if token
    ]
    token_count = len(tokens)

    domain_parts = [part for part in domain.split(".") if part]
    subdomain_count = max(0, len(domain_parts) - 2)

    query_param_count = len([item for item in query.split("&") if item]) if query else 0

    tld = domain_parts[-1] if len(domain_parts) >= 2 else ""
    tld_length = len(tld)

    path_length = len(path)
    has_hyphen_in_domain = 1 if "-" in domain else 0
    number_of_digits = sum(char.isdigit() for char in original_url)

    popular_tlds = {
        "com", "org", "net", "edu", "gov",
        "in", "co", "uk", "de", "io"
    }
    tld_popularity = 1 if tld in popular_tlds else 0

    suspicious_extensions = (
        ".exe", ".scr", ".zip", ".rar",
        ".js", ".bat", ".cmd", ".apk"
    )
    suspicious_file_extension = 1 if path.lower().endswith(suspicious_extensions) else 0

    domain_name_length = len(domain)
    percentage_numeric_chars = (
        number_of_digits / len(original_url) * 100 if original_url else 0
    )

    return [
        url_length,
        has_ip_address,
        dot_count,
        https_flag,
        url_entropy,
        token_count,
        subdomain_count,
        query_param_count,
        tld_length,
        path_length,
        has_hyphen_in_domain,
        number_of_digits,
        tld_popularity,
        suspicious_file_extension,
        domain_name_length,
        percentage_numeric_chars,
    ]


def main():
    print("Loading CSV...")
    df = pd.read_csv(CSV_FILE)

    required_columns = ["URL", "ClassLabel"]
    missing = [column for column in required_columns if column not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing required columns: {missing}")

    df = df.dropna(subset=["URL", "ClassLabel"]).copy()
    df["ClassLabel"] = pd.to_numeric(df["ClassLabel"], errors="coerce")
    df = df.dropna(subset=["ClassLabel"]).copy()
    df["ClassLabel"] = df["ClassLabel"].astype(int)

    labels = set(df["ClassLabel"].unique())
    if not labels.issubset({0, 1}) or len(labels) != 2:
        raise ValueError(
            f"Expected ClassLabel values 0 and 1, found: {sorted(labels)}"
        )

    print("Rows with URL and label:", len(df))
    print("Class counts:")
    print(df["ClassLabel"].value_counts().sort_index().to_string())
    print("\nExtracting features from URLs...")

    feature_rows = []
    valid_indices = []
    for idx, url in df["URL"].items():
        try:
            feature_rows.append(extract_features(url))
            valid_indices.append(idx)
        except (ValueError, TypeError):
            continue

    if not feature_rows:
        raise ValueError("No valid URLs were found in the CSV.")

    X = pd.DataFrame(feature_rows, columns=FEATURES, index=valid_indices)
    y = df.loc[valid_indices, "ClassLabel"]

    print("Valid URLs processed:", len(X))
    print("\nDifferences from CSV precomputed features:")
    if all(feature in df.columns for feature in FEATURES):
        for feature in FEATURES:
            old = pd.to_numeric(df.loc[valid_indices, feature], errors="coerce")
            new = X[feature]
            if feature == "url_entropy":
                mismatch = ((old - new).abs() > 1e-5) & old.notna()
            else:
                mismatch = (old != new) & old.notna()
            print(f"{feature}: {int(mismatch.sum())}")
    else:
        print("Some precomputed feature columns are missing; comparison skipped.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    imputer = SimpleImputer(strategy="median")
    X_train = imputer.fit_transform(X_train)
    X_test = imputer.transform(X_test)

    model = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",
    )

    print("\nTraining model...")
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)

    print("\nPHISHGUARD AI RESULTS")
    print("Dataset rows used:", len(X))
    print("Features used:", len(FEATURES))
    print("Training samples:", len(y_train))
    print("Testing samples:", len(y_test))
    print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
    print("\nClassification report (label 0 then label 1):")
    print(classification_report(
        y_test, predictions, labels=[0, 1],
        target_names=["Phishing", "Legitimate"], zero_division=0
    ))
    print("Confusion matrix (label order 0, 1):")
    print(confusion_matrix(y_test, predictions, labels=[0, 1]))

    print("\nFeature importance:")
    for feature, value in sorted(
        zip(FEATURES, model.feature_importances_),
        key=lambda item: item[1],
        reverse=True,
    ):
        print(f"{feature}: {value:.4f}")

    model_data = {
        "model": model,
        "features": FEATURES,
        "imputer": imputer,
    }
    joblib.dump(model_data, MODEL_OUTPUT)
    print(f"\nModel saved as: {MODEL_OUTPUT}")
    print("You can now run: py app.py")


if __name__ == "__main__":
    main()
