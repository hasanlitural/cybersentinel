CyberSentinel is a Python-based command-line cybersecurity tool that focuses on log analysis and threat detection. It is designed to identify suspicious activities and potential threats utilizing a combination of rule-based detection and machine learning techniques, catering to defensive security and security automation.

### Features
- **Multi-Format Log Analysis:** Supports various log formats including Linux authentication logs, Syslog, Apache access logs, and Windows Event Logs.
- **Rule-Based Threat Detection:** Incorporates 18 detection rules addressing issues like brute-force attacks, web attacks, and privilege escalations.
- **ML Anomaly Detection:** Utilizes methods such as Isolation Forest and Local Outlier Factor to spot unusual behaviors.
- **IP Risk Scoring:** Evaluates behavioral risk scores for source IPs.
- **MITRE ATT&CK Mapping:** Links detection rules with relevant attack techniques.
- **Terminal Interface:** Allows user interaction through the command line.
- **Report Generation:** Can export findings in HTML or JSON formats.
- **Automated Testing:** Includes test suites for various functionalities.

### Technologies Used
The system is built with:
- Python 3, Pandas, NumPy
- Scikit-learn for machine learning components
- Regular Expressions for log parsing
- JSON for data handling
- Argparse for command-line functionality

### Installation Steps
1. Requirements: Python 3.10+, pip.
2. Clone repository:
   ```bash
   git clone https://github.com/hasanlitural/cybersentinel.git
   cd cybersentinel
   ```
3. Install dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```

### Usage
The command-line interface provides various functionalities:
- **Analyze Security Logs:** 
  ```bash
  python cli.py analyze data/sample_logs/auth.log.sample --limit 5
  ```
- **View Detection Rules:**
  ```bash
  python cli.py rules
  ```
- **Generate Security Reports:**
  ```bash
  python cli.py report data/sample_logs/auth.log.sample -o reports/analysis.json -t json
  ```
- Additional commands include alerts and configuration help.

### Threat Detection Capabilities
CyberSentinel includes rules that cover different security concerns:
- **Authentication:** Monitoring logs for unauthorized access attempts.
- **Web Security:** Safeguarding against vulnerabilities like SQL injections.
- **Network Security:** Detecting port scans and unusual connection patterns.
- **System Security:** Tracking suspicious processes and file permissions.

### Machine Learning Application
The system applies various ML techniques, including:
- **Isolation Forest** for anomaly detection
- **Local Outlier Factor** for density-based anomalies
- **Z-Score Analysis** for detecting statistical deviations
- **Time-Series Analysis** for activity volume monitoring

Machine learning findings are indicative and not definitive, warranting further investigation.

### Project Structure
The project consists of a robust directory and file organization, including the main application scripts, data samples, configuration files, test scripts, and utility modules.

### Testing
The project includes comprehensive testing with a verified CLI test run encountering no failures, ensuring reliability in command handling and log format support.

### Limitations
CyberSentinel acknowledges certain limitations:
- Possible false positives in detection rules.
- Issues with log format normalization and missing IP data affecting reporting.
- Machine learning anomalies requiring additional validation.

### Future Improvements
Proposed enhancements include better log parsing, improved threat correlation, diminished false positives, and performance optimization.

### Ethical Considerations
CyberSentinel should only be used for authorized security analysis, emphasizing responsible handling of logs and confidentiality.

### License
A license has not been specified yet. Add a LICENSE file before declaring the project open-source.

CyberSentinel v1.0.0 — Blue Team Security Log Analysis with Python