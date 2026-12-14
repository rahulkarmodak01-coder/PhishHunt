# 🛡️ PhishHunt

### Intelligent Phishing Website Detection Using Machine Learning & Cybersecurity

**Detect. Analyze. Stay Protected.**

PhishHunt is a phishing website detection system that combines **Machine Learning (ML)** and **rule-based cybersecurity analysis** to identify potentially malicious websites.

It consists of a Python Flask backend and a Google Chrome browser extension. The system analyzes website URLs, extracts relevant features, evaluates suspicious patterns, and generates a security assessment.

The project demonstrates how machine learning and traditional cybersecurity techniques can work together to identify potentially dangerous websites.

---

## ✨ Features

- 🤖 **Machine Learning Detection** – Classifies URLs as legitimate or potentially phishing.
- 🔍 **URL Feature Extraction** – Examines URL structure, hostname characteristics, suspicious keywords, and other indicators.
- 🛡️ **Cybersecurity Risk Engine** – Applies rule-based checks to identify suspicious URL patterns.
- 🌐 **Chrome Extension** – Analyze the currently visited website directly from Chrome.
- 📊 **Risk Scoring** – Generates a risk score between 0 and 100.
- 📁 **Scan History** – Maintains previous analysis results using SQLite.
- 📈 **Security Dashboard** – Displays analysis results and scan information.
- ⚡ **Local Backend** – Processes URL analysis through a locally running Flask application.

---

## 🖥️ Project Preview

PhishHunt provides security information such as:

- Website URL
- Machine learning prediction
- ML confidence
- Risk score
- Final security decision
- Previous scan history

_Screenshots of the extension and dashboard can be added here._

---

## 🏗️ System Architecture

PhishHunt follows a client-server architecture.

```text
       ┌─────────────────────────┐
       │       Google Chrome     │
       │                         │
       │   PhishHunt Extension   │
       └────────────┬────────────┘
                    │
                    │ URL Analysis Request
                    ▼
       ┌─────────────────────────┐
       │      Flask Backend      │
       │                         │
       │     API Processing      │
       └────────────┬────────────┘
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
       ┌─────────────────────────┐
       │   Security Assessment   │
       │                         │
       │ Prediction, Confidence  │
       │ and Risk Score          │
       └────────────┬────────────┘
                    │
                    ▼
       ┌─────────────────────────┐
       │   Chrome Extension      │
       │   Displays Results      │
       └─────────────────────────┘
```

### How It Works

1. The user opens a website in Google Chrome.
2. The PhishHunt extension obtains the current website URL.
3. The extension sends the URL to the local Flask backend.
4. The backend extracts URL-based features.
5. The trained ML model generates a prediction.
6. The cybersecurity risk engine evaluates additional suspicious indicators.
7. The backend produces a security assessment.
8. The extension displays the analysis results.

---

## 🧰 Technology Stack

| Technology            | Purpose                           |
| --------------------- | --------------------------------- |
| Python 3.14           | Backend and ML development        |
| Flask                 | Backend application and API       |
| Scikit-learn          | Machine learning                  |
| Pandas                | Data processing                   |
| NumPy                 | Numerical operations              |
| Joblib / Pickle       | Model serialization and loading   |
| JavaScript            | Chrome extension functionality    |
| HTML                  | User interface                    |
| CSS                   | Interface styling                 |
| Chrome Extension APIs | Browser integration               |
| SQLite                | Scan history storage              |
| Git & GitHub          | Version control and collaboration |

**Note:** Python 3.14 is the development environment used for this project. Dependency compatibility may vary; use the Python version supported by the installed packages if you encounter installation issues.

---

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
│   │   ├── phishhunt_model.pkl
│   │   └── diagnostics/
│   │       ├── README.md
│   │       └── evaluation scripts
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
├── README.md
└── PhishHunt Presentation.pdf
```

The repository also includes experimental training and prediction scripts under `backend/ml/`. These are development files and are separate from the production prediction pipeline.

---

## 🚀 Getting Started

Follow these steps to install and run PhishHunt locally.

### Prerequisites

Make sure you have:

- Python installed
- Google Chrome
- Git

Check your installations:

```powershell
python --version
git --version
```

### 1. Clone the Repository

```bash
git clone https://github.com/HimanshuPaul/PhishHunt-Phishing-Detection.git
```

Move into the project directory:

```bash
cd PhishHunt-Phishing-Detection
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate the environment.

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

Run this command from the main project directory:

```bash
python -m backend.app
```

The Flask application starts locally at:

```text
http://127.0.0.1:5000
```

Open the address in your browser to access the PhishHunt dashboard.

Keep the backend terminal running while using the Chrome extension.

### 5. Install the Chrome Extension

1. Open Google Chrome.
2. Visit `chrome://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the `extension` folder from the cloned PhishHunt project.
6. The PhishHunt extension should now appear in Chrome.

### 6. Analyze a Website

1. Start the Flask backend.
2. Open a website in Chrome.
3. Click the PhishHunt extension icon.
4. Start the website analysis.
5. Review the prediction, ML confidence, risk score, and security decision.

---

## 🧠 Detection Methodology

PhishHunt combines two complementary detection approaches.

### 1. Machine Learning Analysis

The ML component extracts URL-based features and passes them to a trained classification model.

The feature extractor analyzes characteristics such as:

- URL length
- Hostname length
- Path length
- Dots, hyphens, underscores, and digits
- Suspicious keywords
- IP address usage
- Punycode detection
- Subdomain count
- Suspicious top-level domains
- URL entropy
- Encoded characters
- Brand-related indicators

The model uses these extracted features to classify a URL as legitimate or potentially phishing.

### 2. Rule-Based Cybersecurity Analysis

The cybersecurity risk engine independently evaluates suspicious URL characteristics.

Its checks include:

- IP-based hostnames
- Suspicious keywords
- Excessive subdomains
- Suspicious top-level domains
- Punycode and encoded characters
- Possible brand impersonation
- Unusual URL structures
- Suspicious query parameters

The risk engine calculates a risk score and contributes to the final security decision.

### 3. Combined Security Assessment

The ML prediction and rule-based analysis work together to produce the final assessment.

The system displays the ML prediction, confidence, risk score, and security decision to help users understand the result.

---

## 📊 Risk Classification

The risk engine uses a score between 0 and 100.

| Risk Score | Classification |
| ---------- | -------------- |
| 0–19       | Low Risk       |
| 20–59      | Suspicious     |
| 60–100     | High Risk      |

These classifications represent the project's configured risk thresholds. They should not be interpreted as a guarantee that a website is safe or malicious.

---

## 🔌 API

The Flask backend exposes an endpoint for URL analysis.

| Endpoint       | Method | Purpose               |
| -------------- | ------ | --------------------- |
| `/api/analyze` | POST   | Analyze a website URL |

The endpoint is intended for communication between the Chrome extension and the Flask backend.

The backend also serves the dashboard and scan-history pages.

---

## 🗄️ Database

PhishHunt uses SQLite to maintain scan history.

The database is initialized automatically when the backend starts. Each local installation maintains its own database.

Scan history can include:

- Analyzed URL
- ML prediction and confidence
- Risk score
- Security decision
- Security indicators
- Timestamp

A separate database download is not required.

---

## 🧪 Machine Learning Development and Diagnostics

The repository includes scripts for model training, experimentation, and evaluation.

**Production files:**

- `backend/ml/predict.py`
- `backend/ml/train_model.py`
- `backend/ml/phishhunt_model.pkl`

**Development and diagnostic files:**

- Dataset duplicate analysis
- Domain overlap analysis
- Exact-domain checks
- Feature comparison
- Model comparison
- Domain-based evaluation
- Known URL testing

Diagnostic scripts are located in:

```text
backend/ml/diagnostics/
```

Run diagnostic modules from the project root. For example:

```bash
python -m backend.ml.diagnostics.check_dataset_duplicates
```

Some diagnostic scripts require the original training dataset, which is not included in the public repository.

---

## ⚠️ Security and Usage Notice

PhishHunt is an educational cybersecurity project.

- Detection results are predictions, not guarantees.
- A low-risk result does not guarantee that a website is safe.
- A suspicious result should be investigated before interacting with the website.
- Do not enter passwords, banking details, or other sensitive information on suspicious websites.
- The backend must be running locally for the extension to communicate with it.
- The production model must remain available at `backend/ml/phishhunt_model.pkl`.
- The current feature extractor analyzes URL characteristics and does not visit the target webpage to inspect its content.
- PhishHunt should not replace professional security tools or independent security verification.

---

## 🛣️ Future Improvements

Potential areas of development include:

- [ ] Improve detection accuracy using additional datasets.
- [ ] Expand detection of brand impersonation.
- [ ] Improve detection of phishing websites hosted on shared platforms.
- [ ] Enhance the Chrome extension interface.
- [ ] Add more detailed security reports.
- [ ] Expand automated testing.
- [ ] Improve model evaluation and monitoring.
- [ ] Explore additional URL and webpage security indicators.
- [ ] Improve deployment and configuration options.

---

## 🤝 Contributing

Contributions, suggestions, and bug reports are welcome.

To contribute:

1. Fork the repository.
2. Create a feature branch.

   ```bash
   git checkout -b feature/your-feature-name
   ```

3. Make your changes.
4. Test your changes.
5. Commit your work.

   ```bash
   git add .
   git commit -m "Describe your changes"
   ```

6. Push your branch.

   ```bash
   git push origin feature/your-feature-name
   ```

7. Open a Pull Request describing your changes.

Please avoid committing:

- Virtual environments
- Local databases
- Private credentials or API keys
- Large datasets without permission
- Unverified experimental model binaries

Changes to the production model or risk engine should include appropriate testing and evaluation.

---

## 👨‍💻 Project Information

| Field        | Details                                                                             |
| ------------ | ----------------------------------------------------------------------------------- |
| Project Name | PhishHunt                                                                           |
| Category     | Cybersecurity / Machine Learning                                                    |
| Platform     | Google Chrome Extension + Python Backend                                            |
| Backend      | Python / Flask                                                                      |
| ML Component | URL-based classification                                                            |
| Database     | SQLite                                                                              |
| Purpose      | Educational and academic project                                                    |
| Repository   | [PhishHunt on GitHub](https://github.com/HimanshuPaul/PhishHunt-Phishing-Detection) |

---

## 📄 License

No open-source license has currently been selected for this project.

Until a license is added, the repository should not be assumed to grant permission to reuse, modify, or redistribute its contents.

---

<p align="center">

**PhishHunt — Detect. Analyze. Stay Protected.** 🛡️

</p>
