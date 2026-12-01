from flask import Flask, render_template, request, redirect, url_for, send_file
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import joblib
import math
import traceback
import re
import socket
import ssl
import ipaddress
import urllib.request
import urllib.error
import pandas as pd
from urllib.parse import urlparse
from datetime import datetime, timezone
import whois
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from io import BytesIO

# =========================================================
# FLASK APP
# =========================================================

app = Flask(__name__)

def normalize_url(url):
    """Normalize and validate an HTTP/HTTPS URL."""
    value = (url or "").strip()

    if not value:
        raise ValueError("URL cannot be empty.")

    # Add HTTPS when the user enters a bare domain.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "https://" + value

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()

    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid HTTP or HTTPS URL.")

    hostname = parsed.hostname.lower()

    try:
        port = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        raise ValueError("Invalid port in URL.")

    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"

    userinfo = (
        parsed.netloc.rsplit("@", 1)[0] + "@"
        if "@" in parsed.netloc
        else ""
    )

    netloc = f"{userinfo}{hostname}{port}"

    return parsed._replace(
        scheme=scheme,
        netloc=netloc
    ).geturl()


# =========================================================
# WHOIS / DOMAIN AGE
# =========================================================

def get_whois_info(url):
    """Retrieve WHOIS details and calculate domain-age/expiry indicators."""
    empty_info = {
        "status": "Unavailable",
        "domain": "Unavailable",
        "creation_date": "Unavailable",
        "expiry_date": "Unavailable",
        "domain_age": "Unavailable",
        "registrar": "Unavailable",
        "name_servers": "Unavailable",
        "age_risk": "Unavailable",
        "expiry_status": "Unavailable",
        "days_to_expiry": None,
        "error": None,
    }

    try:
        hostname = urlparse(normalize_url(url)).hostname
        if not hostname:
            return empty_info

        hostname = hostname.rstrip(".").lower()

        # WHOIS is not applicable to literal IP addresses.
        try:
            ipaddress.ip_address(hostname.strip("[]"))
            info = dict(empty_info)
            info.update({
                "status": "Not Applicable",
                "domain": hostname,
                "creation_date": "Not applicable for IP address",
                "domain_age": "Not applicable for IP address",
                "age_risk": "Not applicable",
                "expiry_date": "Not applicable for IP address",
                "expiry_status": "Not applicable",
            })
            return info
        except ValueError:
            pass

        # WHOIS records belong to the registered domain, not the www host.
        whois_domain = hostname[4:] if hostname.startswith("www.") else hostname
        data = whois.whois(whois_domain)

        def parse_date(value):
            if isinstance(value, (list, tuple)):
                dates = [parse_date(item) for item in value if item is not None]
                return next((item for item in dates if item is not None), None)
            if isinstance(value, datetime):
                if value.tzinfo is None:
                    value = value.replace(tzinfo=timezone.utc)
                return value.astimezone(timezone.utc)
            return None

        creation = parse_date(getattr(data, "creation_date", None))
        expiry = parse_date(getattr(data, "expiration_date", None))
        now = datetime.now(timezone.utc)

        domain_age = "Unavailable"
        age_risk = "Unavailable"
        if creation:
            age_days = (now - creation).days
            if age_days >= 0:
                years, remaining_days = divmod(age_days, 365)
                domain_age = f"{years} years, {remaining_days} days"
                if age_days < 30:
                    age_risk = "Very New Domain"
                elif age_days <= 180:
                    age_risk = "Recently Registered"
                else:
                    age_risk = "Established Domain"
            else:
                age_risk = "Invalid Registration Date"

        expiry_status = "Unavailable"
        days_to_expiry = None
        if expiry:
            days_to_expiry = (expiry.date() - now.date()).days
            if days_to_expiry < 0:
                expiry_status = "Expired"
            elif days_to_expiry == 0:
                expiry_status = "Expires Today"
            elif days_to_expiry <= 30:
                expiry_status = "Expires Soon"
            else:
                expiry_status = "Valid"

        servers = getattr(data, "name_servers", None)
        if isinstance(servers, str):
            servers = [servers]
        servers = sorted({
            str(server).strip().lower()
            for server in (servers or [])
            if str(server).strip()
        })

        # A WHOIS response can be useful even when the registry hides dates.
        has_data = any([
            creation,
            expiry,
            getattr(data, "registrar", None),
            servers,
        ])

        return {
            "status": "WHOIS Data Retrieved" if has_data else "WHOIS Record Incomplete",
            "domain": whois_domain,
            "creation_date": creation.strftime("%Y-%m-%d") if creation else "Unavailable",
            "expiry_date": expiry.strftime("%Y-%m-%d") if expiry else "Unavailable",
            "domain_age": domain_age,
            "registrar": getattr(data, "registrar", None) or "Unavailable",
            "name_servers": ", ".join(servers) if servers else "Unavailable",
            "age_risk": age_risk,
            "expiry_status": expiry_status,
            "days_to_expiry": days_to_expiry,
            "error": None if has_data else "WHOIS server returned no usable registration fields.",
        }

    except Exception as error:
        info = dict(empty_info)
        info["error"] = f"{type(error).__name__}: {error}"
        return info


# =========================================================
# LOAD MACHINE LEARNING MODEL
# =========================================================

model_data = joblib.load("phishing_model.pkl")
model = model_data["model"]
FEATURES = list(model_data["features"])
imputer = model_data["imputer"]

# =========================================================
# DATABASE
# =========================================================

def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            score INTEGER NOT NULL,
            confidence REAL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    try:
        conn.execute("""
            ALTER TABLE scan_history
            ADD COLUMN confidence REAL DEFAULT 0
        """)
    except sqlite3.OperationalError:
        pass

    conn.commit()
    conn.close()

init_db()

# =========================================================
# FEATURE EXTRACTION
# =========================================================

def calculate_entropy(text):
    if not text:
        return 0.0

    frequency = {}

    for char in text:
        frequency[char] = frequency.get(char, 0) + 1

    entropy = 0.0
    length = len(text)

    for count in frequency.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy

def extract_features(url):
    original_url = normalize_url(url)
    parsed = urlparse(original_url)

    domain = parsed.hostname.lower() if parsed.hostname else ""
    path = parsed.path or ""
    query = parsed.query or ""

    # 1. URL length
    url_length = len(original_url)

    # 2. IP address
    try:
        ipaddress.ip_address(domain.strip("[]"))
        has_ip_address = 1
    except ValueError:
        has_ip_address = 0

    # 3. Dot count
    dot_count = original_url.count(".")

    # 4. HTTPS flag
    https_flag = 1 if parsed.scheme.lower() == "https" else 0

    # 5. URL entropy
    url_entropy = calculate_entropy(original_url)

    # 6. Token count
    tokens = [
        token
        for token in re.split(r"[^a-zA-Z0-9]+", original_url)
        if token
    ]
    token_count = len(tokens)

    # 7. Subdomain count
    domain_parts = [part for part in domain.split(".") if part]
    subdomain_count = max(0, len(domain_parts) - 2)

    # 8. Query parameter count
    query_param_count = (
        len([item for item in query.split("&") if item])
        if query else 0
    )

    # 9. TLD length
    tld = domain_parts[-1] if len(domain_parts) >= 2 else ""
    tld_length = len(tld)

    # 10. Path length
    path_length = len(path)

    # 11. Hyphen in domain
    has_hyphen_in_domain = 1 if "-" in domain else 0

    # 12. Number of digits
    number_of_digits = sum(char.isdigit() for char in original_url)

    # 13. TLD popularity
    popular_tlds = {
        "com", "org", "net", "edu", "gov",
        "in", "co", "uk", "de", "io"
    }
    tld_popularity = 1 if tld in popular_tlds else 0

    # 14. Suspicious file extension
    suspicious_extensions = (
        ".exe", ".scr", ".zip", ".rar",
        ".js", ".bat", ".cmd", ".apk"
    )
    suspicious_file_extension = (
        1 if path.lower().endswith(suspicious_extensions) else 0
    )

    # 15. Domain name length
    domain_name_length = len(domain)

    # 16. Percentage of numeric characters
    percentage_numeric_chars = (
        number_of_digits / len(original_url) * 100
        if original_url else 0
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
        percentage_numeric_chars
    ]
# =========================================================
# LIVE SECURITY CHECKS
# =========================================================

def live_security_checks(url):
    """Run basic live checks for a URL. For local testing only."""
    checks = {
        "dns": {"status": "Not Checked", "detail": "DNS check was not completed."},
        "ssl": {"status": "Not Checked", "detail": "SSL/TLS check was not completed."},
        "http": {"status": "Not Checked", "detail": "HTTP check was not completed."},
        "redirect": {"status": "Not Checked", "detail": "Redirect check was not completed."}
    }

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            checks["dns"] = {"status": "Failed", "detail": "No valid hostname found."}
            return checks

        # DNS lookup
        try:
            addresses = socket.getaddrinfo(
                hostname,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM
            )
            ips = sorted({item[4][0] for item in addresses})
            checks["dns"] = {
                "status": "Passed",
                "detail": "Resolved IP address(es): " + ", ".join(ips[:3])
            }
        except (socket.gaierror, OSError, ValueError) as error:
            checks["dns"] = {
                "status": "Failed",
                "detail": f"DNS resolution failed: {type(error).__name__}"
            }

        # TLS certificate/connection check
        if parsed.scheme == "https":
            try:
                context = ssl.create_default_context()
                with socket.create_connection((hostname, parsed.port or 443), timeout=3) as sock:
                    with context.wrap_socket(sock, server_hostname=hostname) as secure_socket:
                        checks["ssl"] = {
                            "status": "Passed",
                            "detail": f"TLS connection established: {secure_socket.version()}"
                        }
            except (OSError, ssl.SSLError, ValueError) as error:
                checks["ssl"] = {
                    "status": "Failed",
                    "detail": f"TLS verification failed: {type(error).__name__}"
                }
        else:
            checks["ssl"] = {"status": "Warning", "detail": "URL uses HTTP, not HTTPS."}

        # HTTP response and redirect check
        try:
            request_obj = urllib.request.Request(
                url,
                headers={"User-Agent": "PhishGuardAI/1.0"},
                method="GET"
            )
            with urllib.request.urlopen(request_obj, timeout=5) as response:
                final_url = response.geturl()
                status_code = response.status
                checks["http"] = {
                    "status": "Passed" if status_code < 400 else "Warning",
                    "detail": f"HTTP response status: {status_code}"
                }
                if final_url != url:
                    checks["redirect"] = {
                        "status": "Warning",
                        "detail": f"Redirected to: {final_url}"
                    }
                else:
                    checks["redirect"] = {
                        "status": "Passed",
                        "detail": "No redirect detected."
                    }
        except urllib.error.HTTPError as error:
            checks["http"] = {
                "status": "Warning",
                "detail": f"HTTP response status: {error.code}"
            }
            checks["redirect"] = {
                "status": "Not Checked",
                "detail": "Redirect chain could not be fully verified."
            }
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
            checks["http"] = {
                "status": "Failed",
                "detail": f"HTTP request failed: {type(error).__name__}"
            }
            checks["redirect"] = {
                "status": "Not Checked",
                "detail": "Redirect could not be verified."
            }
    except (ValueError, TypeError) as error:
        checks["http"] = {
            "status": "Failed",
            "detail": f"Invalid URL: {type(error).__name__}"
        }

    return checks

# =========================================================
# URL ANALYSIS
# =========================================================

def analyze_url(url):
    normalized_url = normalize_url(url)
    feature_values = extract_features(normalized_url)

    if len(FEATURES) != len(feature_values):
        raise ValueError(
            f"Model expects {len(FEATURES)} features, "
            f"but extractor produced {len(feature_values)}."
        )

    # Match feature values to the model's saved feature order.
    feature_map = dict(zip(FEATURES, feature_values))

    feature_df = pd.DataFrame(
        [feature_map],
        columns=FEATURES
    )

    if imputer is not None:
        feature_df = pd.DataFrame(
            imputer.transform(feature_df),
            columns=FEATURES
        )

    prediction = int(model.predict(feature_df)[0])

    probabilities = model.predict_proba(feature_df)[0]
    classes = list(model.classes_)

    # The training dataset uses 0 = Phishing and 1 = Legitimate.
    phishing_index = classes.index(0) if 0 in classes else None
    legitimate_index = classes.index(1) if 1 in classes else None

    if phishing_index is not None:
        phishing_probability = float(probabilities[phishing_index])
    else:
        phishing_probability = 1.0 if prediction == 0 else 0.0

    if legitimate_index is not None:
        legitimate_probability = float(
            probabilities[legitimate_index]
        )
    else:
        legitimate_probability = 1.0 - phishing_probability

    score = round(phishing_probability * 100)
    confidence = round(
        max(phishing_probability, legitimate_probability) * 100,
        2
    )

    result = "Phishing" if prediction == 0 else "Safe"

    reasons = []

    if feature_map.get("has_ip_address", 0):
        reasons.append("URL uses an IP address instead of a domain name.")

    if feature_map.get("https_flag", 0) == 0:
        reasons.append("URL does not use HTTPS.")

    if feature_map.get("has_hyphen_in_domain", 0):
        reasons.append("Domain contains a hyphen.")

    if feature_map.get("suspicious_file_extension", 0):
        reasons.append("URL path contains a potentially suspicious file extension.")

    if feature_map.get("number_of_digits", 0) > 10:
        reasons.append("URL contains many numeric characters.")

    if feature_map.get("url_length", 0) > 75:
        reasons.append("URL is unusually long.")

    if not reasons:
        reasons.append(
            "No obvious warning was detected by these simple checks."
        )

    live_checks = live_security_checks(normalized_url)

    # Heuristic indicators for the report. These are not separate ML probabilities.
    url_risk = min(
        100,
        (20 if feature_map.get("url_length", 0) > 75 else 0)
        + (20 if feature_map.get("token_count", 0) > 10 else 0)
        + (20 if feature_map.get("query_param_count", 0) > 3 else 0)
    )

    domain_risk = min(
        100,
        (50 if feature_map.get("has_ip_address", 0) else 0)
        + (20 if feature_map.get("subdomain_count", 0) > 2 else 0)
        + (15 if feature_map.get("has_hyphen_in_domain", 0) else 0)
        + (15 if feature_map.get("tld_popularity", 0) == 0 else 0)
    )

    security_risk = 0 if feature_map.get("https_flag", 0) else 100

    numeric_risk = min(
        100,
        feature_map.get("percentage_numeric_chars", 0) * 5
        + (20 if feature_map.get("number_of_digits", 0) > 10 else 0)
    )

    risk_breakdown = {
        "url_structure": round(url_risk, 2),
        "domain": round(domain_risk, 2),
        "security": round(security_risk, 2),
        "numeric": round(numeric_risk, 2),
        "overall": round(phishing_probability * 100, 2),
        "phishing_probability": round(phishing_probability * 100, 2),
        "legitimate_probability": round(legitimate_probability * 100, 2)
    }

    return (
        normalized_url,
        result,
        score,
        confidence,
        reasons,
        feature_map,
        live_checks,
        risk_breakdown
    )
# =========================================================
# HOME PAGE
# =========================================================

@app.route("/")
def index():
    return render_template("login.html")

# =========================================================
# REGISTER
# =========================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not all([name, username, email, password]):
            error = "Please fill in all fields."
        else:
            conn = get_db()

            try:
                # Never store the user's original password in the database.
                password_hash = generate_password_hash(password)

                conn.execute(
                    """
                    INSERT INTO users (name, username, email, password)
                    VALUES (?, ?, ?, ?)
                    """,
                    (name, username, email, password_hash)
                )
                conn.commit()
                conn.close()
                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                conn.close()
                error = "Username already exists."

    return render_template("register.html", error=error)

# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute(
            """
            SELECT * FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()
        conn.close()

        # Verify the submitted password against its stored hash.
        # Legacy plaintext passwords are supported temporarily and upgraded
        # to a hash after a successful login.
        if user:
            stored_password = user["password"]
            password_matches = False

            try:
                password_matches = check_password_hash(
                    stored_password, password
                )
            except (ValueError, TypeError):
                password_matches = False

            if not password_matches and stored_password == password:
                password_matches = True
                upgraded_hash = generate_password_hash(password)

                upgrade_conn = get_db()
                upgrade_conn.execute(
                    "UPDATE users SET password = ? WHERE id = ?",
                    (upgraded_hash, user["id"])
                )
                upgrade_conn.commit()
                upgrade_conn.close()

            if password_matches:
                return redirect(url_for("dashboard"))

        error = "Invalid username or password."

    return render_template("login.html", error=error)

# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
def dashboard():
    """Show scan statistics and recent URL scans on the dashboard."""
    conn = get_db()

    total_scans = conn.execute(
        "SELECT COUNT(*) FROM scan_history"
    ).fetchone()[0]

    threats_detected = conn.execute("""
        SELECT COUNT(*) FROM scan_history
        WHERE LOWER(TRIM(result)) = 'phishing'
    """).fetchone()[0]

    safe_urls = conn.execute("""
        SELECT COUNT(*) FROM scan_history
        WHERE LOWER(TRIM(result)) IN ('safe', 'legitimate')
    """).fetchone()[0]

    latest = conn.execute("""
        SELECT confidence FROM scan_history
        ORDER BY id DESC LIMIT 1
    """).fetchone()

    ai_confidence = latest["confidence"] if latest else 0

    recent_scans = conn.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
        LIMIT 10
    """).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        total_scans=total_scans,
        threats_detected=threats_detected,
        safe_urls=safe_urls,
        ai_confidence=ai_confidence,
        # Keep these aliases in case another template uses the old names.
        phishing_count=threats_detected,
        safe_count=safe_urls,
        recent_scans=recent_scans
    )

# =========================================================
# SCAN URL
# =========================================================

@app.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "GET":
        return render_template("scan.html")

    url = request.form.get("url", "").strip()

    if not url:
        return "Please enter a URL.", 400

    try:
        (
            normalized_url,
            result,
            score,
            confidence,
            reasons,
            feature_map,
            live_checks,
            risk_breakdown
        ) = analyze_url(url)

        whois_info = get_whois_info(normalized_url)

        conn = get_db()
        conn.execute(
            """
            INSERT INTO scan_history
            (url, result, score, confidence)
            VALUES (?, ?, ?, ?)
            """,
            (normalized_url, result, score, confidence)
        )
        conn.commit()
        conn.close()

        return render_template(
            "result.html",
            url=normalized_url,
            scanned_url=normalized_url,
            result=result,
            score=score,
            confidence=confidence,
            reasons=reasons,
            feature_map=feature_map,
            live_checks=live_checks,
            risk_breakdown=risk_breakdown,
            whois_info=whois_info
        )

    except Exception as error:
        print("\n========== SCAN ERROR ==========")
        traceback.print_exc()
        print("================================\n")

        return (
            f"Unable to analyze this URL: {type(error).__name__}: {error}",
            500
        )

# =========================================================
# SCAN HISTORY
# =========================================================

@app.route("/history")
def history():
    """Show all scans, or filter by phishing/safe result."""
    result_filter = request.args.get("result", "").strip().lower()
    conn = get_db()

    if result_filter == "phishing":
        records = conn.execute("""
            SELECT * FROM scan_history
            WHERE LOWER(TRIM(result)) = 'phishing'
            ORDER BY id DESC
        """).fetchall()
    elif result_filter == "safe":
        records = conn.execute("""
            SELECT * FROM scan_history
            WHERE LOWER(TRIM(result)) IN ('safe', 'legitimate')
            ORDER BY id DESC
        """).fetchall()
    else:
        result_filter = ""
        records = conn.execute("""
            SELECT * FROM scan_history
            ORDER BY id DESC
        """).fetchall()

    conn.close()

    return render_template(
        "history.html",
        records=records,
        scans=records,
        result_filter=result_filter
    )
# =========================================================
# SECURITY REPORT
# =========================================================

@app.route("/security-report")
def security_report():
    conn = get_db()

    records = conn.execute("""
        SELECT url, result, score, confidence, created_at
        FROM scan_history
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template(
        "history.html",
        scans=records,
        records=records,
        result_filter=""
    )

# =========================================================
# DOWNLOAD PDF REPORT
# =========================================================

@app.route("/download-report")
def download_report():
    conn = get_db()

    requested_url = request.args.get("url", "").strip()
    if requested_url:
        records = conn.execute("""
            SELECT url, result, score, confidence, created_at
            FROM scan_history
            WHERE url = ?
            ORDER BY id DESC
            LIMIT 1
        """, (requested_url,)).fetchall()
    else:
        records = conn.execute("""
            SELECT url, result, score, confidence, created_at
            FROM scan_history
            ORDER BY id DESC
        """).fetchall()

    conn.close()

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=35,
        leftMargin=35,
        topMargin=35,
        bottomMargin=35
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.darkblue,
        spaceAfter=15
    )

    elements = [
        Paragraph("PhishGuard AI - Security Report", title_style),
        Spacer(1, 12),
        Paragraph(
            f"Total scans: {len(records)}",
            styles["Normal"]
        ),
        Spacer(1, 12)
    ]

    table_data = [[
        "URL",
        "Result",
        "Risk %",
        "Confidence %",
        "Date"
    ]]

    for record in records:
        table_data.append([
            Paragraph(str(record["url"]), styles["BodyText"]),
            str(record["result"]),
            str(record["score"]),
            str(record["confidence"] or 0),
            str(record["created_at"])
        ])

    if len(table_data) == 1:
        table_data.append(["No scans found", "-", "-", "-", "-"])

    table = Table(
        table_data,
        colWidths=[190, 65, 45, 65, 95],
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.darkblue),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7)
    ]))

    elements.append(table)
    document.build(elements)

    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="PhishGuard_AI_Report.pdf",
        mimetype="application/pdf"
    )

# =========================================================
# UPDATE PASSWORD
# =========================================================

@app.route("/update-password", methods=["GET", "POST"])
def update_password():
    message = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        old_password = request.form.get("old_password", "")
        new_password = request.form.get("new_password", "")

        if not username or not old_password or not new_password:
            message = "Please fill in all fields."
        else:
            conn = get_db()

            user = conn.execute("""
                SELECT id, password FROM users
                WHERE username = ?
            """, (username,)).fetchone()

            password_matches = False

            if user:
                stored_password = user["password"]

                try:
                    password_matches = check_password_hash(
                        stored_password, old_password
                    )
                except (ValueError, TypeError):
                    password_matches = False

                # Allow existing plaintext records to change password once.
                if not password_matches and stored_password == old_password:
                    password_matches = True

            if user and password_matches:
                new_password_hash = generate_password_hash(new_password)
                conn.execute("""
                    UPDATE users
                    SET password = ?
                    WHERE id = ?
                """, (new_password_hash, user["id"]))

                conn.commit()
                message = "Password updated successfully."
            else:
                message = "Username or current password is incorrect."

            conn.close()

    return render_template(
        "update_password.html",
        message=message
    )

# =========================================================
# RUN APPLICATION
# =========================================================

if __name__ == "__main__":
    app.run(debug=True)