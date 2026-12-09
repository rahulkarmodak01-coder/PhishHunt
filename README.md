# 🛡️ PhishHunt

### Intelligent Phishing Website Detection Using Machine Learning & Cybersecurity

<p align="center">
  **Detect. Analyze. Stay Protected.**
</p>

PhishHunt is an ML-powered phishing website detection system that combines machine learning and cybersecurity-based URL analysis to identify potentially malicious websites.

With a Chrome browser extension and a Python Flask backend, PhishHunt analyzes website URLs and provides security insights, including phishing predictions, ML confidence, risk scores, and security decisions.

Built as an academic cybersecurity project, PhishHunt demonstrates how machine learning and rule-based security analysis can work together to help identify suspicious websites.

---

## ✨ Features

- 🤖 **Machine Learning Detection** — Classifies URLs as legitimate or potentially phishing.
- 🔍 **URL Feature Extraction** — Analyzes URL structure, suspicious keywords, domains, and other characteristics.
- 🛡️ **Cybersecurity Risk Engine** — Uses rule-based checks to identify suspicious URL patterns.
- 🌐 **Chrome Extension** — Analyze the website you're currently visiting directly from your browser.
- 📊 **Risk Scoring** — Assigns a risk score from 0 to 100.
- 📁 **Scan History** — Stores previous analysis results using SQLite.
- ⚡ **Local Processing** — Runs through a locally hosted Flask backend.

## 🖥️ Preview

The PhishHunt extension provides information such as:

- Website URL
- Machine learning prediction
- ML confidence
- Risk score
- Final security decision

_Add screenshots of your Chrome extension and analysis results here._

## 🏗️ Architecture

PhishHunt uses a client-server architecture.

```text
          ┌──────────────────────┐
          │    Google Chrome    │
          │                      │
          │  PhishHunt Extension │
          └──────────┬───────────┘
                     │
                     │ URL Analysis Request
                     ▼
          ┌──────────────────────┐
          │    Flask Backend     │
          │                      │
          │   API Processing     │
          └──────────┬───────────┘
                     │
              ┌──────┴──────┐
              ▼             ▼
       ┌────────────┐ ┌──────────────┐
       │     ML     │ │ Cybersecurity│
       │   Model    │ │  Risk Engine │
       └──────┬─────┘ └──────┬───────┘
              │              │
              └──────┬───────┘
                     ▼
          ┌──────────────────────┐
          │  Security Assessment │
          │                      │
          │ Prediction & Risk    │
          └──────────┬───────────┘
                     │
                     ▼
          ┌──────────────────────┐
          │   Chrome Extension   │
          │   Displays Results   │
          └──────────────────────┘
```

### How It Works

1. Open a website in Google Chrome.
2. PhishHunt obtains the current website URL.
3. The extension sends the URL to the local Flask backend.
4. The backend extracts relevant URL features.
5. The machine learning model predicts whether the URL is legitimate or phishing.
6. The cybersecurity risk engine evaluates additional suspicious indicators.
7. The backend generates a security assessment.
8. The extension displays the analysis results.

## 🧰 Tech Stack

| Technology            | Purpose                    |
| --------------------- | -------------------------- |
| Python 3.13           | Backend and ML development |
| Flask                 | Backend API                |
| Scikit-learn          | Machine learning           |
| Pandas & NumPy        | Data processing            |
| Joblib                | Model loading              |
| JavaScript            | Browser extension          |
| HTML & CSS            | User interface             |
| Chrome Extension APIs | Browser integration        |
| SQLite                | Scan history               |

## 📂 Project Structure

```text
PhishHunt/
│
├── backend/
│   ├── app.py
│   ├── database.py
│   │
│   ├── cybersecurity/
│   │   ├── risk_engine.py
│   │   └── url_analyzer.py
│   │
│   ├── ml/
│   │   ├── predict.py
│   │   ├── train_model.py
│   │   └── phishhunt_model.pkl
│   │
│   ├── static/
│   │   ├── script.js
│   │   └── style.css
│   │
│   └── templates/
│       ├── dashboard.html
│       ├── history.html
│       └── index.html
│
├── extension/
│   ├── background.js
│   ├── content.js
│   ├── manifest.json
│   ├── popup.html
│   ├── popup.js
│   └── icon128.png
│
├── .gitignore
├── .python-version
├── requirements.txt
└── README.md
```

## 🚀 Getting Started

Follow these instructions to run PhishHunt locally.

### Prerequisites

Make sure you have installed:

- Python 3.13
- Google Chrome
- Git

Check your installations:

```bash
python --version
git --version
```

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/PhishHunt.git
```

Move into the project directory:

```bash
cd PhishHunt
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it.

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

**Windows Command Prompt:**

```cmd
.venv\Scripts\activate.bat
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Start the Backend

From the main project directory, execute:

```bash
python backend/app.py
```

The backend will initialize the SQLite database and load the trained machine learning model.

The application runs locally at:

```text
http://127.0.0.1:5000
```

Keep this terminal running while using the extension.

### 5. Install the Chrome Extension

1. Open Google Chrome.
2. Navigate to `chrome://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the `extension` folder inside the cloned PhishHunt directory.
6. The PhishHunt extension will appear in your browser.

### 6. Analyze a Website

1. Make sure the Flask backend is running.
2. Open a website in Chrome.
3. Click the PhishHunt extension icon.
4. Start the website analysis.
5. Review the prediction, confidence, risk score, and security decision.

## 🧠 Detection Methodology

PhishHunt combines two complementary detection approaches.

### Machine Learning Analysis

The ML module extracts URL-based features and passes them to a trained classification model.

Features include:

- URL and hostname length
- Dots, hyphens, underscores, and digits
- Suspicious keywords
- IP address usage
- Punycode detection
- Suspicious top-level domains
- Subdomain characteristics
- Brand-related indicators
- Encoded characters and URL structure

The model predicts whether a URL belongs to the legitimate or phishing category.

### Rule-Based Cybersecurity Analysis

The risk engine independently evaluates suspicious URL characteristics, including:

- IP-based hostnames
- Suspicious keywords
- Excessive subdomains
- Suspicious top-level domains
- Punycode and encoded characters
- Brand impersonation indicators
- Unusual URL structures

### Risk Levels

| Risk Score | Classification |
| ---------- | -------------- |
| 0–19       | 🟢 Low Risk    |
| 20–59      | 🟡 Suspicious  |
| 60–100     | 🔴 High Risk   |

The final security decision considers both the machine learning output and cybersecurity rules.

## 🗄️ Database

PhishHunt uses SQLite to maintain scan history.

The database is automatically initialized when the backend starts. Each installation maintains its own local database.

Stored information includes:

- Analyzed URL
- ML prediction and confidence
- Risk score
- Security decision
- Security indicators
- Timestamp

You do not need to download or configure a database separately.

## ⚠️ Security Notice

- PhishHunt is an educational cybersecurity project.
- Detection results are predictions, not guarantees.
- A low-risk result does not guarantee that a website is safe.
- Do not enter sensitive information on suspicious websites.
- The backend must be running locally for the extension to communicate with it.
- The trained model must remain available at `backend/ml/phishhunt_model.pkl`.
- The project analyzes URL characteristics; its results should not replace professional security tools.

## 🛣️ Future Roadmap

Potential improvements include:

- [ ] Improve detection accuracy using additional datasets.
- [ ] Expand detection of brand impersonation.
- [ ] Improve phishing detection for shared hosting platforms.
- [ ] Enhance the browser extension interface.
- [ ] Add more detailed security reports.
- [ ] Expand automated testing and model evaluation.
- [ ] Improve deployment and configuration options.

## 🤝 Contributing

Contributions, suggestions, and bug reports are welcome.

If you would like to contribute:

1. Fork the repository.
2. Create a new feature branch.
3. Make your changes.
4. Test your changes.
5. Submit a pull request describing your contribution.

Please make sure your changes do not overwrite the production model or introduce sensitive information.

## 👨‍💻 Project Information

**Project:** PhishHunt  
**Category:** Cybersecurity / Machine Learning  
**Platform:** Google Chrome Extension + Python Backend  
**Purpose:** Educational and academic project

## 📄 License

No open-source license has been selected yet. Until a license is added, the repository should not be assumed to grant permission for reuse, modification, or redistribution.

---

<p align="center">
  **PhishHunt — Detect. Analyze. Stay Protected.** 🛡️
</p>
