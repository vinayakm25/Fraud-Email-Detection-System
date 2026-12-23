# 🛡️ Fraud Email Detection System

A Streamlit web application that connects to Gmail via the Gmail API and analyzes incoming emails for phishing, spam, and spoofing indicators using DKIM verification, DMARC DNS checks, content heuristics, and URL inspection.

## ✨ Features

- **Secure Gmail API Integration:** Authenticates locally via OAuth 2.0 (read-only access) to fetch recent inbox messages.
- **Email Authentication Checks:** Verifies cryptographic **DKIM** signatures (`dkimpy`) and queries DNS records for **DMARC** policies (`dnspython`).
- **Content & Keyword Analysis:** Scans email subjects and snippets for common phishing keywords and suspicious phrases.
- **URL & Domain Inspection:** Extracts links from email previews and flags suspicious patterns or domain mismatches, with support for trusted sender domains.
- **Risk Scoring & Classification:** Assigns a composite risk score and classifies messages across severity tiers (*Trusted Sender / Completely Safe*, *Likely Safe*, *Suspicious*, *Potential Spam / Phishing*, and *Dangerous / Threat*).
- **Interactive Dashboard:** Dark-themed Streamlit interface with summary metrics, configurable inbox fetch limits, per-email report cards, and expandable diagnostic details.

## 🛠️ Tech Stack

- **Language:** Python
- **Frontend:** Streamlit
- **Email & Auth:** Google Gmail API (`google-api-python-client`, `google-auth-oauthlib`)
- **Security Checks:** `dkimpy`, `dnspython`, Regular Expressions (`re`)

## 📁 Project Structure

```text
Fraud-Email-Detection-System/
├── .streamlit/
│   └── config.toml        # Dark theme configuration
├── app.py                 # Streamlit UI and email analysis workflow
├── backend.py             # Gmail API auth, DMARC, content/URL checks, and scoring
├── requirements.txt       # Python dependencies
├── .gitignore             # Excludes local OAuth credentials and session tokens
└── README.md
```

## ⚙️ Setup & Installation

### 1. Clone the repository
```bash
git clone [https://github.com/vinayakm25/Fraud-Email-Detection-System.git](https://github.com/vinayakm25/Fraud-Email-Detection-System.git)
cd Fraud-Email-Detection-System
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure Gmail API Credentials
1. Open [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Gmail API** under **APIs & Services → Library**.
3. Configure the **OAuth consent screen** (External) and add the Gmail address you want to scan under **Test users**.
4. Go to **Clients / Credentials → Create Credentials → OAuth client ID**, select **Desktop app**, and download the JSON file.
5. Place the downloaded file in the project root directory and rename it to **`abc.json`**.

> **Security Note:** Never commit `abc.json` or `token.pickle` to GitHub. Both files are listed in `.gitignore` to keep your OAuth credentials and session token strictly local.

### 4. Run the application
```bash
python -m streamlit run app.py
```
On the first launch, sign in with your test Gmail account in the browser to authorize read-only access. A local `token.pickle` file will be generated automatically for subsequent runs.